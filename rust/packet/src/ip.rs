//! IPv4/IPv6 + TCP/UDP header decoding. Port of Go `parsePacket` /
//! `parseTransport` in `parse.go`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// The minimal L3/L4 view of one queued packet. `payload` borrows
/// from the input packet (L4 payload, after the TCP/UDP header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PktInfo<'a> {
    pub family: u8, // 4 or 6
    pub proto: u8,  // PROTO_TCP / PROTO_UDP (after ext-header walk)
    pub src: IpAddr,
    pub dst: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    /// TCP sequence number of the first payload byte (0 for UDP).
    pub seq: u32,
    pub payload: &'a [u8],
    pub tcp: bool,
    pub udp: bool,
    /// r49: IP fragmentation in play (v4 MF / v6 Fragment header
    /// with M=1 on the first fragment). Only the first fragment
    /// carries the L4 header and matches the queue rules, so a
    /// fragmented ClientHello can never be reassembled here:
    /// callers must not pin an allow verdict / connmark on it, or
    /// every later segment of the flow skips judging entirely.
    pub frag: bool,
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// Decode an IPv4/IPv6 packet as delivered by NFQUEUE.
/// `None` means "cannot parse" and callers must ACCEPT (fail-open).
pub fn parse_packet(p0: &[u8]) -> Option<PktInfo<'_>> {
    let p = p0;
    if p.is_empty() {
        return None;
    }
    match p[0] >> 4 {
        4 => {
            if p.len() < 20 {
                return None;
            }
            let ihl = ((p[0] & 0x0f) as usize) * 4;
            if ihl < 20 || p.len() < ihl {
                return None;
            }
            let total = be16(&p[2..4]) as usize;
            // fix54r3: a non-zero total length smaller than the
            // header or larger than the captured packet is
            // malformed; reject before slicing. total == 0 keeps
            // the previous behaviour (use the captured length).
            if total > 0 && (total < ihl || total > p.len()) {
                return None;
            }
            let p = if total > 0 && total < p.len() {
                &p[..total]
            } else {
                p
            };
            // r49: fragmentation. A non-first fragment has no L4
            // header — parsing its payload as TCP/UDP would judge
            // garbage bytes as ports/SNI. Fail open. A first
            // fragment parses, but is flagged (see PktInfo::frag).
            let frag_field = be16(&p[6..8]);
            if frag_field & 0x1fff != 0 {
                return None;
            }
            let mut pi = PktInfo {
                family: 4,
                proto: p[9],
                src: IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15])),
                dst: IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19])),
                src_port: 0,
                dst_port: 0,
                seq: 0,
                payload: &[],
                tcp: false,
                udp: false,
                frag: frag_field & 0x2000 != 0,
            };
            parse_transport(&mut pi, &p[ihl..])
        }
        6 => {
            if p.len() < 40 {
                return None;
            }
            let plen = be16(&p[4..6]) as usize;
            let mut body = &p[40..];
            if plen > 0 && plen < body.len() {
                body = &body[..plen];
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&p[8..24]);
            dst.copy_from_slice(&p[24..40]);
            let mut pi = PktInfo {
                family: 6,
                proto: p[6],
                src: IpAddr::V6(Ipv6Addr::from(src)),
                dst: IpAddr::V6(Ipv6Addr::from(dst)),
                src_port: 0,
                dst_port: 0,
                seq: 0,
                payload: &[],
                tcp: false,
                udp: false,
                frag: false,
            };
            // Walk IPv6 extension headers (Hop-by-Hop / Routing /
            // Dest Options / AH / Fragment) to reach TCP/UDP.
            // ESP (50) cannot be parsed: fail open. r49: a first
            // Fragment (offset 0) is walked through and flagged; a
            // non-first fragment has no L4 header, fail open.
            let mut off = 0usize;
            let mut proto = pi.proto;
            while proto != PROTO_TCP && proto != PROTO_UDP {
                match proto {
                    44 => {
                        // Fragment: next(1) reserved(1) offset/M(2) id(4)
                        if off + 8 > body.len() {
                            return None;
                        }
                        let frag_field = be16(&body[off + 2..off + 4]);
                        if frag_field >> 3 != 0 {
                            return None; // non-first fragment
                        }
                        pi.frag = frag_field & 0x1 != 0;
                        proto = body[off];
                        off += 8;
                    }
                    0 | 43 | 60 => {
                        // Hop-by-Hop, Routing, Destination Options
                        if off + 2 > body.len() {
                            return None;
                        }
                        let hlen = ((body[off + 1] as usize) + 1) * 8;
                        if hlen < 8 || off + hlen > body.len() {
                            return None;
                        }
                        proto = body[off];
                        off += hlen;
                    }
                    51 => {
                        // Authentication Header: (len+2)*4
                        if off + 2 > body.len() {
                            return None;
                        }
                        let hlen = ((body[off + 1] as usize) + 2) * 4;
                        if hlen < 8 || off + hlen > body.len() {
                            return None;
                        }
                        proto = body[off];
                        off += hlen;
                    }
                    _ => return None,
                }
            }
            pi.proto = proto;
            parse_transport(&mut pi, &body[off..])
        }
        _ => None,
    }
}

fn parse_transport<'a>(pi: &mut PktInfo<'a>, t: &'a [u8]) -> Option<PktInfo<'a>> {
    match pi.proto {
        PROTO_UDP => {
            if t.len() < 8 {
                return None;
            }
            pi.udp = true;
            pi.src_port = be16(&t[0..2]);
            pi.dst_port = be16(&t[2..4]);
            pi.payload = &t[8..];
            Some(pi.clone())
        }
        PROTO_TCP => {
            if t.len() < 20 {
                return None;
            }
            pi.tcp = true;
            pi.src_port = be16(&t[0..2]);
            pi.dst_port = be16(&t[2..4]);
            // seq is the sequence number of the first byte in
            // payload; the probe buffer uses it to drop
            // retransmitted bytes.
            pi.seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
            let doff = ((t[12] >> 4) as usize) * 4;
            if doff < 20 || t.len() < doff {
                return None;
            }
            pi.payload = &t[doff..];
            Some(pi.clone())
        }
        _ => None,
    }
}
