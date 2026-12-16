//! NFQUEUE over NETLINK_NETFILTER, hand-written (replaces go-nfqueue).
//! Config: PF_BIND v4/v6, BIND queue, CopyPacket+MaxPacketLen,
//! MaxQueueLen=8192, flags FailOpen|UIDGid. Verdicts: plain,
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
const NFQA_SKUID: u16 = 14;
const NFQA_CFG_CMD: u16 = 17;
const NFQA_CFG_PARAMS: u16 = 18;
const NFQA_CFG_QUEUE_MAXLEN: u16 = 19;
const NFQA_CFG_MASK: u16 = 20;
const NFQA_CFG_FLAGS: u16 = 21;

const CTA_MARK: u16 = 8;

const CFG_CMD_BIND: u8 = 1;
const CFG_CMD_PF_BIND: u8 = 3;
const COPY_PACKET: u8 = 2;
const FLAG_FAIL_OPEN: u32 = 1;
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

pub struct Queue {
    fd: i32,
    pub num: u16,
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
    fn config_cmd(&self, build: impl Fn(&mut MsgBuilder)) -> io::Result<()> {
        let seq = self.next_seq();
        let mut m = MsgBuilder::new(
            (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG,
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            self.num,
        );
        build(&mut m);
        self.send_msg(&m.bytes())?;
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
            if n < 16 {
                continue;
            }
            let typ = u16::from_ne_bytes([buf[4], buf[5]]);
            let msg_seq = u32::from_ne_bytes(buf[8..12].try_into().unwrap_or([0; 4]));
            if typ == NLMSG_ERROR && msg_seq == seq {
                if n < 20 {
                    return Ok(());
                }
                let code = i32::from_ne_bytes(buf[16..20].try_into().unwrap_or([0; 4]));
                if code == 0 {
                    return Ok(());
                }
                return Err(io::Error::from_raw_os_error(-code));
            }
            // unrelated message: keep waiting for our ack
        }
    }

    pub fn open(num: u16, max_packet_len: u32) -> io::Result<Arc<Queue>> {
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
            seq: AtomicU64::new(1),
            send_mu: Mutex::new(()),
            shutdown: AtomicBool::new(false),
        });
        // PF_BIND both families (best effort: repeat binds / missing
        // family must not fail the queue; BIND below is the strict one
        // whose EPERM drives hot-takeover retry in run()).
        for pf in [sys::AF_INET as u16, sys::AF_INET6 as u16] {
            let _ = q.config_cmd(|m| {
                let mut cmd = [0u8; 4];
                cmd[0] = CFG_CMD_PF_BIND;
                cmd[2..4].copy_from_slice(&pf.to_be_bytes());
                m.attr(NFQA_CFG_CMD, &cmd);
            });
        }
        let bind_res = q.config_cmd(|m| {
            let mut cmd = [0u8; 4];
            cmd[0] = CFG_CMD_BIND;
            m.attr(NFQA_CFG_CMD, &cmd);
        });
        if let Err(e) = bind_res {
            unsafe { sys::close(fd) };
            return Err(e);
        }
        let params_res = q.config_cmd(|m| {
            let mut p = [0u8; 5];
            p[0..4].copy_from_slice(&max_packet_len.to_be_bytes());
            p[4] = COPY_PACKET;
            m.attr(NFQA_CFG_PARAMS, &p);
        });
        if let Err(e) = params_res {
            unsafe { sys::close(fd) };
            return Err(e);
        }
        let _ = q.config_cmd(|m| m.attr_u32_be(NFQA_CFG_QUEUE_MAXLEN, 8192));
        let flags_res = q.config_cmd(|m| {
            m.attr_u32_be(NFQA_CFG_FLAGS, FLAG_FAIL_OPEN | FLAG_UID_GID);
            m.attr_u32_be(NFQA_CFG_MASK, FLAG_FAIL_OPEN | FLAG_UID_GID);
        });
        if let Err(e) = flags_res {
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
        let mut st = self.mu.lock().unwrap_or_else(|e| e.into_inner());
        self.flush_locked(&mut st);
        st.last_key = String::new();
    }
    /// Returns true to stop the receive loop.
    pub fn handle(&self, err: &io::Error, shutting_down: bool) -> bool {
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
        let r = unsafe { sys::poll(&mut pfd, 1, 500) };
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
