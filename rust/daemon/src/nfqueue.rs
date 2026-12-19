//! NFQUEUE over NETLINK_NETFILTER, hand-written (replaces go-nfqueue).
//! Config: ONE combined NFQNL_MSG_CONFIG (BIND + CopyPacket/
//! MaxPacketLen + MaxQueueLen=8192 + flags FailOpen|UIDGid), like
//! go-nfqueue's Open. No PF_BIND: kernel treats it as a no-op since
//! 2012, and sending BIND/PARAMS/FLAGS as separate ACKed messages
//! left a window where PARAMS/FLAGS found no instance and failed
//! ENODEV (vivo soft-reboot, 2026-12-16: "open DNS queue failed:
//! No such device" while queues 90/91 were bound by mtkfusionrild).
//! In one message the kernel creates the instance and applies the
//! params atomically in nfqnl_recv_config. Verdicts: plain,
//! connmark (NFQA_CT/CTA_MARK), modified packet. Receive errors
//! classified like Go queueerr.go (fatal stops + onFatal once,
//! ENOBUFS counted never sleeps, transient rate-limited + 25ms).
use crate::sys;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const NFNL_SUBSYS_QUEUE: u16 = 3;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_VERDICT: u16 = 1;
const NFQNL_MSG_CONFIG: u16 = 2;

const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 2;
const NFQA_MARK: u16 = 3;
const NFQA_PAYLOAD: u16 = 10;
const NFQA_CT: u16 = 11;
const NFQA_SKUID: u16 = 16; // NFQA_UID (nfnetlink_queue.h)
const NFQA_CFG_CMD: u16 = 1; // enum nfqnl_attr_config, NOT nfqnl_attr_type
const NFQA_CFG_PARAMS: u16 = 2;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 3;
const NFQA_CFG_MASK: u16 = 4;
const NFQA_CFG_FLAGS: u16 = 5;

const CTA_MARK: u16 = 8;

const CFG_CMD_BIND: u8 = 1;
const COPY_PACKET: u8 = 2;
const FLAG_FAIL_OPEN: u32 = 1;
// r165: NFQA_CFG_F_CONNTRACK。内核 nfqnl_recv_verdict 只在队列
// 开了这个 flag 时才解析 verdict 里的 NFQA_CT/CTA_MARK；不开则
// connmark 静默不落，判定旁路（connmark RETURN/DROP）从未生效，
// 每包都进 NFQUEUE 用户态（真机 1347 诊断：SNI 队列 17 分钟
// 97679 包、connmark hits=0、全软件卡顿主因）。
const FLAG_CONNTRACK: u32 = 2;
const FLAG_UID_GID: u32 = 8;

const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLMSG_ERROR: u16 = 2;

#[derive(Clone, Default)]
pub struct Attribute {
    pub packet_id: Option<u32>,
    pub mark: Option<u32>,
    pub uid: Option<u32>,
    pub payload: Option<Vec<u8>>,
}

fn nl_align(n: usize) -> usize {
    (n + 3) & !3
}

struct MsgBuilder {
    buf: Vec<u8>,
}
impl MsgBuilder {
    fn new(msg_type: u16, flags: u16, seq: u32, queue: u16) -> Self {
        let mut buf = vec![0u8; 16];
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        // nfgenmsg: family=AF_UNSPEC, version=0, res_id=queue (BE)
        buf.push(0);
        buf.push(0);
        buf.extend_from_slice(&queue.to_be_bytes());
        MsgBuilder { buf }
    }
    fn attr(&mut self, attr_type: u16, payload: &[u8]) {
        let len = 4 + payload.len();
        let start = self.buf.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        while self.buf.len() - start < nl_align(len) {
            self.buf.push(0);
        }
    }
    fn attr_u32_be(&mut self, attr_type: u16, v: u32) {
        self.attr(attr_type, &v.to_be_bytes());
    }
    fn bytes(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

/// The single open-config message (go-nfqueue Open parity): BIND +
/// PARAMS(CopyPacket, max_packet_len) + QUEUE_MAXLEN + FLAGS/MASK
/// in one NFQNL_MSG_CONFIG, so nfqnl_recv_config creates the
/// instance and applies params/flags in the same call. Split into
/// separate messages, PARAMS/FLAGS can hit a missing instance and
/// fail ENODEV even though BIND was ACKed.
pub fn build_open_config(num: u16, seq: u32, max_packet_len: u32) -> Vec<u8> {
    build_open_config_ct(num, seq, max_packet_len, true)
}

pub fn build_open_config_ct(num: u16, seq: u32, max_packet_len: u32, conntrack: bool) -> Vec<u8> {
    let mut m = MsgBuilder::new(
        (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        num,
    );
    let mut cmd = [0u8; 4];
    cmd[0] = CFG_CMD_BIND;
    m.attr(NFQA_CFG_CMD, &cmd);
    let mut p = [0u8; 5];
    p[0..4].copy_from_slice(&max_packet_len.to_be_bytes());
    p[4] = COPY_PACKET;
    m.attr(NFQA_CFG_PARAMS, &p);
    m.attr_u32_be(NFQA_CFG_QUEUE_MAXLEN, 32768); // r202 全端口入队量涨, 队列扩容防 fail-open 漏判
    // r167: conntrack=false 是 EOPNOTSUPP 降级形态 (真机 1445:
    // 内核不支持 NFQA_CFG_F_CONNTRACK 时整条 config 被拒、守护
    // 退出)。降级后 verdict connmark 仍被忽略, 放行旁路靠
    // NFQA_MARK + 链上 CONNMARK 存 (rules::DECISION_ALLOW_MARK)。
    let flags = FLAG_FAIL_OPEN | FLAG_UID_GID | if conntrack { FLAG_CONNTRACK } else { 0 };
    m.attr_u32_be(NFQA_CFG_FLAGS, flags);
    m.attr_u32_be(NFQA_CFG_MASK, flags);
    m.bytes()
}

pub struct Queue {
    fd: i32,
    pub num: u16,
    /// r167: 内核是否接受了 NFQA_CFG_F_CONNTRACK。false 时
    /// verdict connmark 无效, 放行走 NFQA_MARK 链上存。
    pub conntrack: bool,
    seq: AtomicU64,
    send_mu: Mutex<()>,
    pub shutdown: AtomicBool,
}

impl Queue {
    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed) as u32
    }

    fn send_msg(&self, msg: &[u8]) -> io::Result<()> {
        let _g = self.send_mu.lock().unwrap_or_else(|e| e.into_inner());
        let mut addr = sys::SockaddrNl {
            nl_family: sys::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let r = unsafe {
            sys::sendto(
                self.fd,
                msg.as_ptr(),
                msg.len(),
                0,
                &mut addr as *mut sys::SockaddrNl as *const u8,
                std::mem::size_of::<sys::SockaddrNl>() as u32,
            )
        };
        if r < 0 {
            Err(sys::last_err())
        } else {
            Ok(())
        }
    }

    /// Send a config message and wait for its ACK (NLMSG_ERROR).
    /// Packet messages arriving meanwhile are not expected before bind
    /// completes; any non-ACK message is dropped here (queue not yet
    /// delivering because params not set / hook not registered).
    fn send_config_and_wait_ack(&self, msg: &[u8], seq: u32) -> io::Result<()> {
        self.send_msg(msg)?;
        // wait ack with timeout
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut buf = vec![0u8; 4096];
        loop {
            let remain = deadline.saturating_duration_since(std::time::Instant::now());
            if remain.is_zero() {
                return Err(io::Error::from_raw_os_error(sys::ETIMEDOUT));
            }
            let mut pfd = sys::PollFd { fd: self.fd, events: sys::POLLIN, revents: 0 };
            let r = unsafe { sys::poll(&mut pfd, 1, remain.as_millis() as i32) };
            if r <= 0 {
                continue;
            }
            let n = unsafe { sys::recv(self.fd, buf.as_mut_ptr(), buf.len(), 0) };
            if n < 0 {
                let e = sys::last_err();
                if e.raw_os_error() == Some(sys::EINTR) {
                    continue;
                }
                return Err(e);
            }
            let n = n as usize;
            // Scan every message in the datagram: our ACK may not be
            // first (coalesced with an earlier notification), and
            // discarding it would hang until the 5s timeout.
            let mut off = 0usize;
            while off + 16 <= n {
                let len =
                    u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap_or([0; 4])) as usize;
                if len < 16 || off + len > n {
                    break;
                }
                let typ = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                let msg_seq =
                    u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap_or([0; 4]));
                if typ == NLMSG_ERROR && msg_seq == seq {
                    if len < 20 {
                        return Ok(());
                    }
                    let code = i32::from_ne_bytes(
                        buf[off + 16..off + 20].try_into().unwrap_or([0; 4]),
                    );
                    if code == 0 {
                        return Ok(());
                    }
                    return Err(io::Error::from_raw_os_error(-code));
                }
                off += nl_align(len);
            }
            // unrelated message(s): keep waiting for our ack
        }
    }

    pub fn open(num: u16, max_packet_len: u32) -> io::Result<Arc<Queue>> {
        match Self::open_ct(num, max_packet_len, true) {
            Ok(q) => Ok(q),
            Err(e) if e.raw_os_error() == Some(sys::EOPNOTSUPP) => {
                // r167: 内核不支持 CONNTRACK flag (真机 1445 守护
                // 因此退出、拦截为零)。换新 socket 降级重开:
                // 失败的 BIND 可能已建 instance 绑旧 portid,
                // 同 socket 重 BIND 会 EBUSY。
                crate::logf!(
                    "queue {}: NFQA_CFG_F_CONNTRACK not supported, reopening without it (allow bypass via chain CONNMARK)",
                    num
                );
                Self::open_ct(num, max_packet_len, false)
            }
            Err(e) => Err(e),
        }
    }

    fn open_ct(num: u16, max_packet_len: u32, conntrack: bool) -> io::Result<Arc<Queue>> {
        let fd = unsafe { sys::socket(sys::AF_NETLINK, 3, sys::NETLINK_NETFILTER) };
        if fd < 0 {
            return Err(sys::last_err());
        }
        let mut addr = sys::SockaddrNl {
            nl_family: sys::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let r = unsafe {
            sys::bind(
                fd,
                &mut addr as *mut sys::SockaddrNl as *const u8,
                std::mem::size_of::<sys::SockaddrNl>() as u32,
            )
        };
        if r < 0 {
            let e = sys::last_err();
            unsafe { sys::close(fd) };
            return Err(e);
        }
        // best-effort 4MiB rcvbuf (Go openQueue logs failure, continues)
        if let Err(e) = sys::setsockopt_int(fd, sys::SOL_SOCKET, sys::SO_RCVBUF, 4 << 20) {
            crate::logf!("queue {}: set rcvbuf failed (continuing): {}", num, sys::err_str(&e));
        }
        let q = Arc::new(Queue {
            fd,
            num,
            conntrack,
            seq: AtomicU64::new(1),
            send_mu: Mutex::new(()),
            shutdown: AtomicBool::new(false),
        });
        // One combined BIND+PARAMS+MAXLEN+FLAGS message, one ACK
        // (see build_open_config). EPERM = queue held by another
        // portid (old daemon), EBUSY = held by this portid, ENODEV =
        // queue subsystem not registered yet; run() retries all
        // three, so propagate the errno untouched.
        let seq = q.next_seq();
        let msg = build_open_config_ct(num, seq, max_packet_len, conntrack);
        if let Err(e) = q.send_config_and_wait_ack(&msg, seq) {
            unsafe { sys::close(fd) };
            return Err(e);
        }
        Ok(q)
    }

    fn verdict_msg(&self, id: u32, accept: bool) -> MsgBuilder {
        let mut m = MsgBuilder::new(
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT,
            NLM_F_REQUEST,
            self.next_seq(),
            self.num,
        );
        let mut hdr = [0u8; 8];
        hdr[0..4].copy_from_slice(&(if accept { NF_ACCEPT } else { NF_DROP }).to_be_bytes());
        hdr[4..8].copy_from_slice(&id.to_be_bytes());
        m.attr(NFQA_VERDICT_HDR, &hdr);
        m
    }

    pub fn set_verdict(&self, id: u32, accept: bool) -> io::Result<()> {
        self.send_msg(&self.verdict_msg(id, accept).bytes())
    }

    pub fn set_verdict_connmark(&self, id: u32, accept: bool, mark: u32) -> io::Result<()> {
        let mut m = self.verdict_msg(id, accept);
        // NFQA_CT nested { CTA_MARK = mark }
        let mut inner = Vec::new();
        inner.extend_from_slice(&8u16.to_ne_bytes());
        inner.extend_from_slice(&CTA_MARK.to_ne_bytes());
        inner.extend_from_slice(&mark.to_be_bytes());
        m.attr(NFQA_CT | 0x8000, &inner);
        self.send_msg(&m.bytes())
    }

    /// r167: verdict 带 NFQA_MARK, 内核把 skb->mark 设为 mark
    /// (整值替换, 调用方须保留原 mark 位)。SNI 放行置
    /// DECISION_ALLOW_MARK 后包继续走 mangle 链尾存 connmark。
    pub fn set_verdict_mark(&self, id: u32, accept: bool, mark: u32) -> io::Result<()> {
        let mut m = self.verdict_msg(id, accept);
        m.attr_u32_be(NFQA_MARK, mark);
        self.send_msg(&m.bytes())
    }

    pub fn set_verdict_modpacket(&self, id: u32, accept: bool, packet: &[u8]) -> io::Result<()> {
        let mut m = self.verdict_msg(id, accept);
        m.attr(NFQA_PAYLOAD, packet);
        self.send_msg(&m.bytes())
    }

    pub fn close(&self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
    pub fn close_fd(&self) {
        unsafe { sys::close(self.fd) };
    }
}

// ---- r196 ctnetlink connmark 直写 ----
// 诊断0008(临时 root vivo)/0005(永久 root): verdict NFQA_MARK
// 链尾 CONNMARK 存位命中恒 0, vivo 又无 connbytes, 放行连接
// 每包进 SNI 队列。改由守护按五元组走 ctnetlink 直接更新
// conntrack mark (自研 Rust, 不依赖 NFQA_CFG_F_CONNTRACK、
// 不 spawn conntrack 命令), 链上 connmark RETURN/DROP 旁路
// 随即生效。原 verdict mark/connmark 保留作双保险。
const NFNL_SUBSYS_CTNETLINK: u16 = 1;
const IPCTNL_MSG_CT_NEW: u16 = 0;
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

pub(crate) struct CtTuple {
    family: u8,
    proto: u8,
    src: [u8; 16],
    dst: [u8; 16],
    addr_len: usize,
    sport: u16,
    dport: u16,
}

fn parse_ct_tuple(pkt: &[u8]) -> Option<CtTuple> {
    if pkt.len() < 20 { return None; }
    match pkt[0] >> 4 {
        4 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 4 { return None; }
            let proto = pkt[9];
            if proto != 6 && proto != 17 { return None; }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src[..4].copy_from_slice(&pkt[12..16]);
            dst[..4].copy_from_slice(&pkt[16..20]);
            Some(CtTuple {
                family: 2, proto, src, dst, addr_len: 4,
                sport: u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]),
                dport: u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]),
            })
        }
        6 => {
            if pkt.len() < 44 { return None; }
            // 只认无扩展头的 TCP/UDP; 有扩展头放弃直写, 原
            // verdict 路径兜底, 不猜偏移。
            let proto = pkt[6];
            if proto != 6 && proto != 17 { return None; }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            dst.copy_from_slice(&pkt[24..40]);
            Some(CtTuple {
                family: 10, proto, src, dst, addr_len: 16,
                sport: u16::from_be_bytes([pkt[40], pkt[41]]),
                dport: u16::from_be_bytes([pkt[42], pkt[43]]),
            })
        }
        _ => None,
    }
}

fn build_ct_mark_msg(t: &CtTuple, mark: u32, seq: u32) -> Vec<u8> {
    let mut ip = MsgBuilder::new(0, 0, 0, 0);
    ip.buf.clear();
    let (st, dt) = if t.addr_len == 4 {
        (CTA_IP_V4_SRC, CTA_IP_V4_DST)
    } else {
        (CTA_IP_V6_SRC, CTA_IP_V6_DST)
    };
    ip.attr(st, &t.src[..t.addr_len]);
    ip.attr(dt, &t.dst[..t.addr_len]);
    let mut pr = MsgBuilder::new(0, 0, 0, 0);
    pr.buf.clear();
    pr.attr(CTA_PROTO_NUM, &[t.proto]);
    pr.attr(CTA_PROTO_SRC_PORT, &t.sport.to_be_bytes());
    pr.attr(CTA_PROTO_DST_PORT, &t.dport.to_be_bytes());
    let mut tuple = MsgBuilder::new(0, 0, 0, 0);
    tuple.buf.clear();
    tuple.attr(CTA_TUPLE_IP | 0x8000, &ip.buf);
    tuple.attr(CTA_TUPLE_PROTO | 0x8000, &pr.buf);
    let mut m = MsgBuilder::new(
        (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        0,
    );
    m.buf[16] = t.family; // nfgen_family
    m.attr(CTA_TUPLE_ORIG | 0x8000, &tuple.buf);
    m.attr_u32_be(CTA_MARK, mark);
    m.bytes()
}

static CT_SOCK: Mutex<Option<i32>> = Mutex::new(None);
static CT_SEQ: AtomicU64 = AtomicU64::new(1);
static CT_LOGGED_OK: AtomicBool = AtomicBool::new(false);
static CT_LOGGED_FAIL: AtomicBool = AtomicBool::new(false);

/// 按包五元组直接写 conntrack mark。成功/失败各记一次日志,
/// 供诊断定性; 失败不影响 verdict 本身。
pub fn set_connmark_for_packet(pkt: &[u8], mark: u32) {
    let Some(t) = parse_ct_tuple(pkt) else { return };
    set_connmark_tuple(&t, mark);
}

fn set_connmark_tuple(t: &CtTuple, mark: u32) {
    let seq = CT_SEQ.fetch_add(1, Ordering::Relaxed) as u32;
    let msg = build_ct_mark_msg(&t, mark, seq);
    let mut guard = CT_SOCK.lock().unwrap_or_else(|e| e.into_inner());
    if guard.is_none() {
        let fd = unsafe { sys::socket(sys::AF_NETLINK, 3, sys::NETLINK_NETFILTER) };
        if fd < 0 {
            if !CT_LOGGED_FAIL.swap(true, Ordering::Relaxed) {
                crate::logf!("ctnetlink connmark socket failed errno={}", sys::errno());
            }
            return;
        }
        let mut addr = sys::SockaddrNl {
            nl_family: sys::AF_NETLINK as u16, nl_pad: 0, nl_pid: 0, nl_groups: 0,
        };
        let r = unsafe {
            sys::bind(fd, &mut addr as *mut sys::SockaddrNl as *const u8,
                      std::mem::size_of::<sys::SockaddrNl>() as u32)
        };
        if r < 0 {
            if !CT_LOGGED_FAIL.swap(true, Ordering::Relaxed) {
                crate::logf!("ctnetlink connmark bind failed errno={}", sys::errno());
            }
            unsafe { sys::close(fd) };
            return;
        }
        *guard = Some(fd);
    }
    let fd = guard.unwrap();
    let mut addr = sys::SockaddrNl {
        nl_family: sys::AF_NETLINK as u16, nl_pad: 0, nl_pid: 0, nl_groups: 0,
    };
    let sent = unsafe {
        sys::sendto(fd, msg.as_ptr(), msg.len(), 0,
                    &mut addr as *mut sys::SockaddrNl as *const u8,
                    std::mem::size_of::<sys::SockaddrNl>() as u32)
    };
    if sent < 0 {
        if !CT_LOGGED_FAIL.swap(true, Ordering::Relaxed) {
            crate::logf!("ctnetlink connmark send failed errno={}", sys::errno());
        }
        return;
    }
    // r220: ACK drain 每 32 次直写才做一轮 (旧版每包持全局锁
    // 最多 16 次 recv, 四队列判定串行排队)。ACK 只用于首次
    // 成功/失败日志, 积压由周期 drain 清, 不影响直写本身。
    static CT_DRAIN_CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    if CT_DRAIN_CTR.fetch_add(1, Ordering::Relaxed) % 32 != 0 {
        return;
    }
    // r200: 去 ACK 等待。sendto 在 verdict 前顺序不变
    // (调用方先直写后 verdict); ACK 由内核在 sendto 处理
    // 中同步排队, MSG_DONTWAIT 非阻塞 drain 即可定性,
    // 不 poll 等待、不占全局锁临界区。栈缓冲免每包
    // 4096 Vec 分配。日志只记首次成功/失败 (同旧)。
    const MSG_DONTWAIT: i32 = 0x40;
    let mut buf = [0u8; 512];
    for _ in 0..16 {
        let n = unsafe { sys::recv(fd, buf.as_mut_ptr(), buf.len(), MSG_DONTWAIT) };
        if n < 20 { break; }
        let n = n as usize;
        let mut off = 0usize;
        while off + 20 <= n {
            let len = u32::from_ne_bytes(
                buf[off..off + 4].try_into().unwrap_or([0; 4]),
            ) as usize;
            if len < 20 || off + len > n { break; }
            let typ = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            if typ == NLMSG_ERROR {
                let code = i32::from_ne_bytes(
                    buf[off + 16..off + 20].try_into().unwrap_or([0; 4]),
                );
                if code == 0 {
                    if !CT_LOGGED_OK.swap(true, Ordering::Relaxed) {
                        crate::logf!("ctnetlink connmark direct write ok (r196 bypass)");
                    }
                } else if !CT_LOGGED_FAIL.swap(true, Ordering::Relaxed) {
                    crate::logf!("ctnetlink connmark direct write rejected errno={}", -code);
                }
            }
            off += nl_align(len);
        }
    }
}


/// r218 诊断1733: 开机 grace 启动时给已存在的存量流补打
/// grace connmark。守护起来前已建立的连接 (抖音预载/系统
/// 服务) 不进判定队列或 connbytes 窗口已过, 拿不到 grace
/// 标, Box 核心插入劫持后被中途改道毒化。启动这一刻
/// Box 核心未起、存量流全是直连, 打标安全; 只打公网
/// TCP/UDP、跳 DNS/NTP/Box 端口、跳已 BLOCK/GRACE、跳
/// 私网/环回/假 IP (198.18/16 是代理 fake-ip, 本就走
/// 代理不能改直连)。返回打标条数, 读不到表返回 0。
pub fn stamp_existing_grace_flows(mark: u32) -> usize {
    let Ok(text) = std::fs::read_to_string("/proc/net/nf_conntrack") else {
        return 0;
    };
    let tuples = parse_conntrack_grace_candidates(&text, mark);
    let n = tuples.len();
    for t in &tuples {
        set_connmark_tuple(t, mark);
    }
    n
}

pub(crate) fn parse_conntrack_grace_candidates(text: &str, grace_mark: u32) -> Vec<CtTuple> {
    let mut out = Vec::new();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        // ipv4 2 tcp 6 431999 ESTABLISHED src=.. dst=.. ...
        // ipv6 10 udp 17 29 src=.. dst=.. ...
        if toks.len() < 8 {
            continue;
        }
        let proto = match toks[2] {
            "tcp" => 6u8,
            "udp" => 17u8,
            _ => continue,
        };
        let kv = |k: &str| -> Option<&str> {
            toks.iter()
                .filter_map(|t| t.strip_prefix(k))
                .next()
        };
        let (Some(src_s), Some(dst_s), Some(sport_s), Some(dport_s)) =
            (kv("src="), kv("dst="), kv("sport="), kv("dport="))
        else {
            continue;
        };
        let (Ok(sport), Ok(dport)) = (sport_s.parse::<u16>(), dport_s.parse::<u16>()) else {
            continue;
        };
        if matches!(dport, 53 | 5353 | 5355 | 123 | 7890 | 9898) {
            continue;
        }
        let mark: u32 = kv("mark=")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if mark == grace_mark || mark == crate::rules::CONN_MARK_BLOCK {
            continue;
        }
        let (Ok(src_ip), Ok(dst_ip)) = (
            src_s.parse::<std::net::IpAddr>(),
            dst_s.parse::<std::net::IpAddr>(),
        ) else {
            continue;
        };
        if !grace_stamp_dst_ok(&dst_ip) || src_ip.is_loopback() {
            continue;
        }
        let (family, addr_len, src, dst) = match (src_ip, dst_ip) {
            (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
                let mut s = [0u8; 16];
                let mut d = [0u8; 16];
                s[..4].copy_from_slice(&a.octets());
                d[..4].copy_from_slice(&b.octets());
                (2u8, 4usize, s, d)
            }
            (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
                (10u8, 16usize, a.octets(), b.octets())
            }
            _ => continue,
        };
        out.push(CtTuple { family, proto, src, dst, addr_len, sport, dport });
        if out.len() >= 4096 {
            break;
        }
    }
    out
}

fn grace_stamp_dst_ok(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(a) => {
            let o = a.octets();
            !(a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_unspecified()
                || o[0] == 0
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || (o[0] == 100 && (o[1] & 0xc0) == 64))
        }
        std::net::IpAddr::V6(a) => {
            !(a.is_loopback()
                || a.is_multicast()
                || a.is_unspecified()
                || (a.segments()[0] & 0xffc0) == 0xfe80
                || (a.segments()[0] & 0xfe00) == 0xfc00)
        }
    }
}

fn parse_packet_msg(buf: &[u8]) -> Option<Attribute> {
    // nlmsghdr 16 + nfgenmsg 4, then attrs
    if buf.len() < 20 {
        return None;
    }
    let mut attr = Attribute::default();
    let mut off = 20usize;
    while off + 4 <= buf.len() {
        let len = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        let typ = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]) & 0x3fff;
        if len < 4 || off + len > buf.len() {
            break;
        }
        let payload = &buf[off + 4..off + len];
        match typ {
            NFQA_PACKET_HDR => {
                if payload.len() >= 4 {
                    attr.packet_id = Some(u32::from_be_bytes(payload[0..4].try_into().ok()?));
                }
            }
            NFQA_MARK => {
                if payload.len() >= 4 {
                    attr.mark = Some(u32::from_be_bytes(payload[0..4].try_into().ok()?));
                }
            }
            NFQA_SKUID => {
                if payload.len() >= 4 {
                    attr.uid = Some(u32::from_be_bytes(payload[0..4].try_into().ok()?));
                }
            }
            NFQA_PAYLOAD => {
                attr.payload = Some(payload.to_vec());
            }
            _ => {}
        }
        off += nl_align(len);
    }
    Some(attr)
}

// ---- receive loop + queue error classification (Go queueerr.go) ----

pub struct QueueErrHandler {
    queue: u16,
    /// r154: 无错误时 recovered() 免锁（旧版每包锁一次 mutex）
    dirty: AtomicBool,
    mu: Mutex<ErrState>,
    pub on_fatal: Option<Arc<dyn Fn() + Send + Sync>>,
}
struct ErrState {
    last_key: String,
    window_from_ms: u64,
    suppressed: u64,
    enobufs: u64,
    fatal_fired: bool,
}

impl QueueErrHandler {
    pub fn new(queue: u16) -> Self {
        QueueErrHandler {
            queue,
            dirty: AtomicBool::new(false),
            mu: Mutex::new(ErrState {
                last_key: String::new(),
                window_from_ms: 0,
                suppressed: 0,
                enobufs: 0,
                fatal_fired: false,
            }),
            on_fatal: None,
        }
    }
    fn flush_locked(&self, st: &mut ErrState) {
        if st.suppressed > 0 && !st.last_key.is_empty() {
            crate::logf!(
                "queue {} error: {} (suppressed {} repeats)",
                self.queue,
                st.last_key,
                st.suppressed
            );
        }
        st.suppressed = 0;
    }
    pub fn recovered(&self) {
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return;
        }
        let mut st = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        self.flush_locked(&mut st);
        st.last_key = String::new();
    }
    /// Returns true to stop the receive loop.
    pub fn handle(&self, err: &io::Error, shutting_down: bool) -> bool {
        self.dirty.store(true, Ordering::Relaxed);
        if shutting_down {
            return true;
        }
        let code = err.raw_os_error().unwrap_or(0);
        let msg = format!("netlink receive: {}", sys::err_str(err));
        if code == sys::EBADF {
            let fire = {
                let mut st = self.mu.lock().unwrap_or_else(|e| e.into_inner());
                self.flush_locked(&mut st);
                st.last_key = String::new();
                crate::logf!("queue {} error: {} (fatal, receive loop exiting)", self.queue, msg);
                let fire = self.on_fatal.is_some() && !st.fatal_fired;
                st.fatal_fired = true;
                fire
            };
            if fire {
                if let Some(f) = &self.on_fatal {
                    f();
                }
            }
            return true;
        }
        let enobufs = code == sys::ENOBUFS;
        {
            let mut st = self.mu.lock().unwrap_or_else(|e| e.into_inner());
            if enobufs {
                st.enobufs += 1;
            }
            let now = sys::mono_ms();
            if msg != st.last_key {
                self.flush_locked(&mut st);
                crate::logf!("queue {} error: {}", self.queue, msg);
                st.last_key = msg;
                st.window_from_ms = now;
            } else if now - st.window_from_ms >= 5000 {
                st.suppressed += 1;
                self.flush_locked(&mut st);
                st.window_from_ms = now;
            } else {
                st.suppressed += 1;
            }
        }
        if !enobufs {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        false
    }
}

/// Receive loop: parse packet messages, hand to hook (which shards to
/// workers). Runs until shutdown flag or fatal error.
pub fn recv_loop<F>(q: Arc<Queue>, qeh: Arc<QueueErrHandler>, mut hook: F)
where
    F: FnMut(Attribute),
{
    let mut buf = vec![0u8; 262144];
    loop {
        if q.shutdown.load(Ordering::Relaxed) {
            return;
        }
        let mut pfd = sys::PollFd { fd: q.fd, events: sys::POLLIN, revents: 0 };
        // r200: 500ms->2s 闲置唤醒; 关闭时 join 至多等 2s
        // (4 队列并行, stop 等进程 15s 内)。
        let r = unsafe { sys::poll(&mut pfd, 1, 2000) };
        if r == 0 {
            continue;
        }
        if r < 0 {
            let e = sys::last_err();
            if e.raw_os_error() == Some(sys::EINTR) {
                continue;
            }
            if qeh.handle(&e, q.shutdown.load(Ordering::Relaxed)) {
                return;
            }
            continue;
        }
        let n = unsafe { sys::recv(q.fd, buf.as_mut_ptr(), buf.len(), 0) };
        if n < 0 {
            let e = sys::last_err();
            if e.raw_os_error() == Some(sys::EINTR) {
                continue;
            }
            if qeh.handle(&e, q.shutdown.load(Ordering::Relaxed)) {
                return;
            }
            continue;
        }
        let n = n as usize;
        let mut off = 0usize;
        while off + 16 <= n {
            let len = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap_or([0; 4])) as usize;
            if len < 16 || off + len > n {
                break;
            }
            let typ = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            if typ == NLMSG_ERROR {
                if len >= 20 {
                    let code = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap_or([0; 4]));
                    if code != 0 {
                        let e = io::Error::from_raw_os_error(-code);
                        if qeh.handle(&e, q.shutdown.load(Ordering::Relaxed)) {
                            return;
                        }
                    }
                }
            } else if typ & 0xff == NFQNL_MSG_PACKET && typ >> 8 == NFNL_SUBSYS_QUEUE {
                qeh.recovered();
                if let Some(attr) = parse_packet_msg(&buf[off..off + len]) {
                    hook(attr);
                }
            }
            off += nl_align(len);
        }
    }
}

#[cfg(test)]
mod ct_tests {
    use super::*;
    #[test]
    fn ct_tuple_and_msg_v4() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 168, 5, 10]);
        pkt[16..20].copy_from_slice(&[1, 2, 3, 4]);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        let t = parse_ct_tuple(&pkt).unwrap();
        assert_eq!((t.family, t.proto, t.sport, t.dport), (2, 6, 12345, 443));
        let msg = build_ct_mark_msg(&t, 0x4e520001, 7);
        assert_eq!(u32::from_ne_bytes(msg[0..4].try_into().unwrap()) as usize, msg.len());
        assert_eq!(u16::from_ne_bytes(msg[4..6].try_into().unwrap()), (1 << 8) | 0);
        assert_eq!(msg[16], 2);
        // CTA_MARK be32 在消息尾部
        assert_eq!(&msg[msg.len() - 4..], &0x4e520001u32.to_be_bytes());
    }
    #[test]
    fn ct_tuple_v6_and_ext_reject() {
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x60;
        pkt[6] = 17;
        pkt[40..42].copy_from_slice(&5353u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        let t = parse_ct_tuple(&pkt).unwrap();
        assert_eq!((t.family, t.proto, t.dport), (10, 17, 443));
        pkt[6] = 0; // hop-by-hop 扩展头不猜
        assert!(parse_ct_tuple(&pkt).is_none());
    }
}
