//! r185 自研内核直写 IP 拦截: Rust 直接走 NETLINK_NETFILTER
//! ipset 协议建 hash:net 集合、批量灌 CIDR、swap 原子切换,
//! 不 spawn ipset 进程、不经 iptables-restore 逐条灌装。
//! 链上只挂几条 -m set DROP (与 ipset 后端同形态, 门控 iptables)。
//! 内核没开 ip_set (vivo 临时root 实测建集合 Invalid argument)
//! 时探测如实失败, 上层回退 nft/iptables 分桶, 不硬撑。
use crate::sys;
use std::net::IpAddr;
use std::os::unix::io::RawFd;

const AF_NETLINK: i32 = 16;
const NETLINK_NETFILTER: i32 = 12;
const NFNL_SUBSYS_IPSET: u16 = 6;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLMSG_ERROR: u16 = 2;
const IPSET_PROTOCOL: u8 = 7;
const IPSET_PROTOCOL_MIN: u8 = 6;
// ipset_cmd
const CMD_PROTOCOL: u16 = 1;
const CMD_CREATE: u16 = 2;
const CMD_DESTROY: u16 = 3;
const CMD_FLUSH: u16 = 4;
const CMD_SWAP: u16 = 6;
const CMD_ADD: u16 = 9;
const CMD_TYPE: u16 = 13;
// command attrs
const A_PROTOCOL: u16 = 1;
const A_SETNAME: u16 = 2;
const A_TYPENAME: u16 = 3;
const A_SETNAME2: u16 = 3;
const A_REVISION: u16 = 4;
const A_FAMILY: u16 = 5;
const A_FLAGS: u16 = 6;
const A_DATA: u16 = 7;
const A_ADT: u16 = 8;
const A_LINENO: u16 = 9;
const A_PROTOCOL_MIN: u16 = 10;
// cadt attrs
const A_IP: u16 = 1;
const A_CIDR: u16 = 3;
const A_HASHSIZE: u16 = 18;
const A_MAXELEM: u16 = 19;
const FLAG_EXIST: u32 = 1;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_F_NET_BYTEORDER: u16 = 0x4000; // ipset 强制校验, 缺失 -> IPSET_ERR_PROTOCOL(4097)

fn align4(n: usize) -> usize { (n + 3) & !3 }

fn attr(out: &mut Vec<u8>, ty: u16, payload: &[u8]) {
    let len = 4 + payload.len();
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(payload);
    while out.len() % 4 != 0 { out.push(0); }
}
fn attr_u8(out: &mut Vec<u8>, ty: u16, v: u8) { attr(out, ty, &[v]); }
fn attr_u32(out: &mut Vec<u8>, ty: u16, v: u32) { attr(out, ty | NLA_F_NET_BYTEORDER, &v.to_be_bytes()); } // be32 + netorder 标志, 缺一内核拒 4097
fn attr_str(out: &mut Vec<u8>, ty: u16, s: &str) {
    let mut p = s.as_bytes().to_vec();
    p.push(0);
    attr(out, ty, &p);
}
fn attr_nested(out: &mut Vec<u8>, ty: u16, inner: &[u8]) {
    attr(out, ty | NLA_F_NESTED, inner);
}

struct Sock { fd: RawFd, seq: u32, proto: u8, proto_err: Option<String> }
impl Drop for Sock {
    fn drop(&mut self) { unsafe { sys::close(self.fd); } }
}
impl Sock {
    fn open() -> Result<Sock, String> {
        let fd = unsafe { sys::socket(AF_NETLINK, 3 /*SOCK_RAW*/, NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(format!("netlink socket 失败 errno={}", sys::errno()));
        }
        // 5s 收发超时, 不无限挂
        let tv: [i64; 2] = [5, 0];
        unsafe {
            sys::setsockopt(fd, 1, 20, tv.as_ptr() as *const u8, 16); // SOL_SOCKET SO_RCVTIMEO
            sys::setsockopt(fd, 1, 21, tv.as_ptr() as *const u8, 16); // SO_SNDTIMEO
        }
        let mut sock = Sock { fd, seq: 1, proto: IPSET_PROTOCOL, proto_err: None };
        sock.negotiate();
        Ok(sock)
    }
    /// CMD_PROTOCOL 协商: 内核回 PROTOCOL/PROTOCOL_MIN,
    /// 取 min(7, 内核) 且不低于内核 min; 问不到保持 7
    /// (r185 写死 6 被 protocol=7 内核以 errno=4097 拒)。
    fn negotiate(&mut self) {
        let mut a = Vec::new();
        attr_u8(&mut a, A_PROTOCOL, IPSET_PROTOCOL);
        // r204: 协商失败留痕。CMD_PROTOCOL 都回 EINVAL =
        // ip_set 子系统未注册 (永久 root 的 IPSET_LKM 模块
        // 目录 2312 还在、0152 已消失), 与 create 参数被拒
        // 分开报, 不再笼统 errno=22。
        let resp = match self.cmd(CMD_PROTOCOL, 0, &a) {
            Ok(r) => Some(r),
            Err(e) => { self.proto_err = Some(e); None }
        };
        if let Some(resp) = resp {
            let (mut kmax, mut kmin) = (0u8, 0u8);
            for (ty, v) in parse_attrs(&resp) {
                if v.is_empty() { continue; }
                if ty == A_PROTOCOL { kmax = v[0]; }
                if ty == A_PROTOCOL_MIN { kmin = v[0]; }
            }
            // 多数命令要求与内核 protocol 完全相等, 用内核回的值
            let _ = kmin;
            if (IPSET_PROTOCOL_MIN..=IPSET_PROTOCOL).contains(&kmax) {
                self.proto = kmax;
            }
        }
    }
    /// 发一条 ipset 命令并等 ACK; 返回 Ok(响应 payload attrs 区) 或 Err(内核错误码描述)
    fn cmd(&mut self, cmd: u16, family: u8, attrs: &[u8]) -> Result<Vec<u8>, String> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let mut msg = Vec::with_capacity(16 + 4 + attrs.len());
        let total = 16 + 4 + attrs.len();
        msg.extend_from_slice(&(total as u32).to_le_bytes());
        msg.extend_from_slice(&((NFNL_SUBSYS_IPSET << 8) | cmd).to_le_bytes());
        msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_le_bytes());
        msg.extend_from_slice(&seq.to_le_bytes());
        msg.extend_from_slice(&0u32.to_le_bytes()); // pid
        msg.push(family); // nfgen_family
        msg.push(0); // version
        msg.extend_from_slice(&0u16.to_be_bytes()); // res_id
        msg.extend_from_slice(attrs);
        let sent = unsafe { sys::send(self.fd, msg.as_ptr(), msg.len(), 0) };
        if sent < 0 {
            return Err(format!("netlink send 失败 errno={}", sys::errno()));
        }
        let mut buf = vec![0u8; 65536];
        loop {
            let n = unsafe { sys::recv(self.fd, buf.as_mut_ptr(), buf.len(), 0) };
            if n < 0 {
                return Err(format!("netlink recv 失败 errno={}", sys::errno()));
            }
            let data = &buf[..n as usize];
            let mut off = 0usize;
            while off + 16 <= data.len() {
                let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
                if len < 16 || off + len > data.len() { break; }
                let ty = u16::from_le_bytes(data[off + 4..off + 6].try_into().unwrap());
                let rseq = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
                if rseq != seq { off += align4(len); continue; }
                if ty == NLMSG_ERROR {
                    if len < 20 { return Err("netlink 短错误包".into()); }
                    let err = i32::from_le_bytes(data[off + 16..off + 20].try_into().unwrap());
                    if err == 0 {
                        return Ok(Vec::new());
                    }
                    return Err(format!("内核拒 errno={}", -err));
                }
                // 正常响应 (TYPE 等): payload = nfgenmsg 后 attrs
                if len > 20 {
                    return Ok(data[off + 20..off + len].to_vec());
                }
                return Ok(Vec::new());
            }
        }
    }
}

fn parse_attrs(data: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let len = u16::from_le_bytes(data[off..off + 2].try_into().unwrap()) as usize;
        let ty = u16::from_le_bytes(data[off + 2..off + 4].try_into().unwrap()) & 0x3fff;
        if len < 4 || off + len > data.len() { break; }
        out.push((ty, data[off + 4..off + len].to_vec()));
        off += align4(len);
    }
    out
}

fn family_byte(fam: i32) -> u8 { if fam == 6 { 10 } else { 2 } } // AF_INET6/AF_INET

/// 问内核 hash:net 该 family 的最高 revision; 问不到回 None
fn type_revision(sock: &mut Sock, fam: i32) -> Option<u8> {
    let mut a = Vec::new();
    attr_u8(&mut a, A_PROTOCOL, sock.proto);
    attr_str(&mut a, A_TYPENAME, "hash:net");
    attr_u8(&mut a, A_FAMILY, family_byte(fam));
    let resp = sock.cmd(CMD_TYPE, family_byte(fam), &a).ok()?;
    for (ty, v) in parse_attrs(&resp) {
        if ty == A_REVISION && !v.is_empty() {
            return Some(v[0]);
        }
        if ty == A_DATA {
            for (ty2, v2) in parse_attrs(&v) {
                if ty2 == A_REVISION && !v2.is_empty() {
                    return Some(v2[0]);
                }
            }
        }
    }
    None
}

fn create_set(sock: &mut Sock, name: &str, fam: i32, exist: bool) -> Result<(), String> {
    let rev = type_revision(sock, fam);
    // 协商到的 revision 先试; 被拒 (诊断0005 永久 root errno=22)
    // 再从高到低试其余 revision, 不因一次协商值不对就判直写
    // 不可用 (hash:net 现行 rev<=6)。真没 ip_set 时全试仍失败,
    // 如实回退 xkernel。
    let mut revs: Vec<u8> = Vec::new();
    if let Some(r) = rev { revs.push(r); }
    for r in [6u8, 5, 4, 3, 2, 1, 0] {
        if !revs.contains(&r) { revs.push(r); }
    }
    let mut last = String::new();
    for r in revs {
        let mut data = Vec::new();
        attr_u32(&mut data, A_HASHSIZE, 4096);
        attr_u32(&mut data, A_MAXELEM, 131072); // r202 cap 分档 65536/族, 集合留余量
        let mut a = Vec::new();
        attr_u8(&mut a, A_PROTOCOL, sock.proto);
        attr_str(&mut a, A_SETNAME, name);
        attr_str(&mut a, A_TYPENAME, "hash:net");
        attr_u8(&mut a, A_REVISION, r);
        attr_u8(&mut a, A_FAMILY, family_byte(fam));
        if exist {
            attr_u32(&mut a, A_FLAGS, FLAG_EXIST);
        }
        attr_nested(&mut a, A_DATA, &data);
        match sock.cmd(CMD_CREATE, family_byte(fam), &a) {
            Ok(_) => return Ok(()),
            Err(e) => {
                // 已存在且 exist 语义: 内核带 FLAG_EXIST 本应成功;
                // 仍报 EEXIST(17) 视作已建好
                if exist && e.contains("errno=17") {
                    return Ok(());
                }
                last = e;
            }
        }
    }
    Err(last)
}

/// r203: 同名集合可能被旧版/其它后端以不同 hashsize/maxelem
/// 建过 (kdirect hashsize4096, ipset 后端旧版无 hashsize,
/// r202 maxelem 65536->131072), create -exist 参数不一致
/// 内核回 EINVAL(22) 整段判直写不可用 (永久 root 本可写
/// 集合却回退规则直写)。撞 22/17 时拆掉旧集重建一次;
/// 正式集被链引用拆不掉时 destroy 失败、重试仍失败,
/// 由 apply_fam 忽略正式集 create 失败靠 swap 换参数。
fn create_set_recover(sock: &mut Sock, name: &str, fam: i32, exist: bool) -> Result<(), String> {
    match create_set(sock, name, fam, exist) {
        Ok(()) => Ok(()),
        Err(e) if e.contains("errno=22") || e.contains("errno=17") => {
            let _ = simple_cmd(sock, CMD_DESTROY, name, None);
            create_set(sock, name, fam, false)
        }
        Err(e) => Err(e),
    }
}

fn simple_cmd(sock: &mut Sock, cmd: u16, name: &str, name2: Option<&str>) -> Result<(), String> {
    let mut a = Vec::new();
    attr_u8(&mut a, A_PROTOCOL, sock.proto);
    attr_str(&mut a, A_SETNAME, name);
    if let Some(n2) = name2 {
        attr_str(&mut a, A_SETNAME2, n2);
    }
    sock.cmd(cmd, 2, &a).map(|_| ())
}

/// 探测: 真建真加真删一个临时集合。Ok=内核支持直写。
pub fn probe() -> Result<(), String> {
    let mut sock = Sock::open()?;
    if let Some(e) = &sock.proto_err {
        return Err(format!("ip_set 子系统未注册（IPSET_LKM 未加载，协议协商 {e}）"));
    }
    let name = "NORA_QP_KSET";
    let _ = simple_cmd(&mut sock, CMD_DESTROY, name, None);
    create_set_recover(&mut sock, name, 4, false)
        .map_err(|e| format!("内核直写建集合被拒（{e}）"))?;
    let r = add_batch(&mut sock, name, 4, &["127.0.0.1/32".to_string()]);
    let _ = simple_cmd(&mut sock, CMD_DESTROY, name, None);
    r.map_err(|e| format!("内核直写加元素被拒（{e}）"))
}

fn element_attr(cidr: &str, fam: i32) -> Option<Vec<u8>> {
    let (ip_s, prefix) = match cidr.split_once('/') {
        Some((i, p)) => (i, p.parse::<u8>().ok()?),
        None => (cidr, if fam == 6 { 128 } else { 32 }),
    };
    let ip: IpAddr = ip_s.parse().ok()?;
    // hash:net: CIDR 0 非法, 前缀超界/族不匹配整批 ADD 会被拒, 先过滤
    let max = if fam == 6 { 128 } else { 32 };
    if prefix == 0 || prefix > max { return None; }
    let mut ip_inner = Vec::new();
    match ip {
        IpAddr::V4(v4) => { if fam == 6 { return None; } attr(&mut ip_inner, 1 | NLA_F_NET_BYTEORDER, &v4.octets()); }
        IpAddr::V6(v6) => { if fam != 6 { return None; } attr(&mut ip_inner, 2 | NLA_F_NET_BYTEORDER, &v6.octets()); }
    }
    let mut data = Vec::new();
    attr_nested(&mut data, A_IP, &ip_inner);
    attr_u8(&mut data, A_CIDR, prefix);
    // 只产出一层 DATA; ADT 单容器由 add_batch 统一包
    let mut out = Vec::new();
    attr_nested(&mut out, A_DATA, &data);
    Some(out)
}

/// 批量 ADD: 每条消息塞多个 ADT 容器, 一次 ACK 一批。
fn add_batch(sock: &mut Sock, name: &str, fam: i32, cidrs: &[String]) -> Result<(), String> {
    for chunk in cidrs.chunks(256) {
        // 内核只认一个顶层 ADT 容器内并列多个 DATA; 多个顶层 ADT
        // 经 nla_parse 同 type 覆盖, 只剩最后一个 (静默丢元素)
        let mut datas = Vec::new();
        for c in chunk {
            if let Some(el) = element_attr(c, fam) { datas.extend_from_slice(&el); }
        }
        if datas.is_empty() { continue; }
        let mut a = Vec::new();
        attr_u8(&mut a, A_PROTOCOL, sock.proto);
        attr_str(&mut a, A_SETNAME, name);
        attr_u32(&mut a, A_FLAGS, FLAG_EXIST);
        // 带 ADT 必须带顶层 LINENO, 否则 IPSET_ERR_PROTOCOL(4097);
        // 只放顶层, 元素内不放 (放元素内出错走 EINTR 误导路径)
        attr_u32(&mut a, A_LINENO, 1);
        attr_nested(&mut a, A_ADT, &datas);
        sock.cmd(CMD_ADD, family_byte(fam), &a)?;
    }
    Ok(())
}

/// 灌装一族: 建正式+临时集合, 临时批量灌满后 swap 原子切换。
/// 返回灌入条数; Err 时正式集合保持旧内容不动 (上层回退)。
pub fn apply_fam(fam: i32, set: &str, cidrs: &[String]) -> Result<i64, String> {
    let tmp = format!("{set}_t");
    let mut sock = Sock::open()?;
    if let Some(e) = &sock.proto_err {
        return Err(format!("ip_set 子系统未注册（IPSET_LKM 未加载，协议协商 {e}）"));
    }
    // r203: 正式集 create 失败不中止。旧集参数不一致时
    // EINVAL 且被链引用拆不掉, 但 swap 本就会把 tmp 的
    // 参数/内容整体换给正式集; 正式集真不存在时 create
    // 本应成功, 若失败 swap 会如实报错回退。
    let _ = create_set_recover(&mut sock, set, fam, true);
    create_set_recover(&mut sock, &tmp, fam, true)?;
    simple_cmd(&mut sock, CMD_FLUSH, &tmp, None)?;
    if let Err(e) = add_batch(&mut sock, &tmp, fam, cidrs) {
        let _ = simple_cmd(&mut sock, CMD_DESTROY, &tmp, None);
        return Err(e);
    }
    simple_cmd(&mut sock, CMD_SWAP, &tmp, Some(set))?;
    let _ = simple_cmd(&mut sock, CMD_DESTROY, &tmp, None);
    Ok(cidrs.len() as i64)
}

/// 只拆探测集, 不碰正式集合 (probe_kernel 用)
pub fn destroy_probe() {
    if let Ok(mut sock) = Sock::open() {
        for sn in ["NORA_QP_KSET", "NORA_QP_KSET_t"] {
            let _ = simple_cmd(&mut sock, CMD_DESTROY, sn, None);
        }
    }
}

/// 拆集合 (后端切换/停机时, 无 ipset 二进制也能清干净)
pub fn destroy_sets() {
    if let Ok(mut sock) = Sock::open() {
        for sn in ["NORA_AD_IP", "NORA_AD_IP6", "NORA_AD_IP_t", "NORA_AD_IP6_t", "NORA_QP_KSET"] {
            let _ = simple_cmd(&mut sock, CMD_DESTROY, sn, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn element_v4_encoding() {
        let el = element_attr("1.2.3.0/24", 4).unwrap();
        // ADT(DATA(IP(IPV4=1.2.3.0), CIDR=24)) 嵌套长度自洽
        let outer = parse_attrs(&el);
        assert_eq!(outer.len(), 1);
        assert_eq!(outer[0].0, A_DATA);
        let inner = parse_attrs(&outer[0].1);
        assert_eq!(inner[0].0, A_IP);
        assert_eq!(inner[1].0, A_CIDR);
        assert_eq!(inner[1].1[0], 24);
        let ip = parse_attrs(&inner[0].1);
        assert_eq!(ip[0].1, vec![1, 2, 3, 0]);
    }
    #[test]
    fn u32_attrs_be32_and_protocol7() {
        // r185: protocol 写死 6 被 protocol=7 内核 errno=4097 拒;
        // u32 小端会让 hashsize/maxelem/flags 全错位
        assert_eq!(IPSET_PROTOCOL, 7);
        let mut a = Vec::new();
        attr_u32(&mut a, A_FLAGS, FLAG_EXIST);
        assert_eq!(&a[4..8], &[0, 0, 0, 1]);
        // r187: 缺 NLA_F_NET_BYTEORDER 内核拒 4097 (r185/r186 真因)
        assert_eq!(u16::from_le_bytes(a[2..4].try_into().unwrap()), A_FLAGS | NLA_F_NET_BYTEORDER);
    }
    #[test]
    fn element_ip_netorder_and_single_data() {
        let el = element_attr("1.2.3.0/24", 4).unwrap();
        let outer = parse_attrs(&el);
        assert_eq!(outer.len(), 1);
        assert_eq!(outer[0].0, A_DATA);
        let inner = parse_attrs(&outer[0].1);
        let ip = parse_attrs(&inner[0].1);
        // parse_attrs 已 mask 掉标志位, 直接查原始 type
        let raw = &inner[0].1;
        assert_eq!(u16::from_le_bytes(raw[2..4].try_into().unwrap()), 1 | NLA_F_NET_BYTEORDER);
        assert_eq!(ip[0].1, vec![1, 2, 3, 0]);
        assert!(element_attr("1.2.3.0/0", 4).is_none());
        assert!(element_attr("1.2.3.0/33", 4).is_none());
        assert!(element_attr("2001:db8::/32", 4).is_none());
    }
    #[test]
    fn element_v6_and_bad() {
        assert!(element_attr("2001:db8::/32", 6).is_some());
        assert!(element_attr("not-an-ip/24", 4).is_none());
    }
}
