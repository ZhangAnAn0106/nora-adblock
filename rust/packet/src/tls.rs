//! TLS ClientHello SNI extraction. Port of Go `parse.go`
//! (`parseTLSServerNamesState` and friends). Also the DoT path:
//! DoT (TCP/853, DoQ-alt 784) is judged by exactly this SNI
//! parser — see `fresh::is_dot_port` / `fresh::parse_dot_sni`.

use crate::name::{clean_sni_name, Candidates};

/// Tri-state result of ClientHello parsing (fix54r37).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniState {
    /// Incomplete record/handshake: wait for more bytes.
    NeedMore,
    /// Complete ClientHello (or non-TLS) with no usable SNI.
    None,
    /// server_name extracted.
    Found,
    /// fix54r46: encrypted_client_hello extension (0xfe0d)
    /// present. The outer server_name is only the public name —
    /// judging or learning it mis-attributes the flow. Callers
    /// must not allow/learn on it; block-only judging, then IP
    /// fallback decides. Candidates still carry the outer name.
    Ech,
}

/// TLS encrypted_client_hello extension type (RFC 9849).
pub const ECH_EXTENSION_TYPE: u16 = 0xfe0d;
/// r191: 旧草案 encrypted_server_name / 早期 ECH 扩展码
/// 0xffce。老客户端/中间盒仍可能发, 外层名同样只是公开名,
/// 按 ECH 处理 (block-only), 不得当真名放行/学习。
pub const ECH_LEGACY_EXTENSION_TYPE: u16 = 0xffce;

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// Extract the SNI from a TLS ClientHello fully contained in `b`.
/// Incomplete records report `None` so callers ACCEPT.
pub fn parse_tls_server_name(b: &[u8]) -> Option<String> {
    let (cands, st) = parse_tls_server_names_state(b);
    if st == SniState::Found {
        Some(cands.first)
    } else {
        None
    }
}

/// Distinguishes "not enough bytes yet" from "complete hello,
/// definitively no SNI" (ECH outer hello, no server_name
/// extension, malformed-but-complete). Handshake bytes are
/// reassembled across TLS records, so a hello split over records
/// (not just TCP segments) also parses.
pub fn parse_tls_server_name_state(b: &[u8]) -> (String, SniState) {
    let (cands, st) = parse_tls_server_names_state(b);
    (cands.first, st)
}

/// [`parse_tls_server_name_state`] plus every additional distinct
/// server_name candidate (r49 parser-differential guard:
/// duplicate server_name extensions / multiple host_name entries
/// are illegal TLS, but stacks disagree on first-vs-last —
/// judging only one lets the other through. Callers block when
/// ANY candidate is blocked; `extra` is empty on the normal
/// single-name path).
pub fn parse_tls_server_names_state(b0: &[u8]) -> (Candidates, SniState) {
    let mut b = b0;
    if b.len() < 5 {
        if b.is_empty() || b[0] == 0x16 {
            return (Candidates::new(), SniState::NeedMore);
        }
        return (Candidates::new(), SniState::None);
    }
    if b[0] != 0x16 {
        return (Candidates::new(), SniState::None);
    }
    // Fast path: whole handshake in the first record (the norm) —
    // slice it, no copy. Only multi-record hellos pay for assembly.
    let rec_len = be16(&b[3..5]) as usize;
    if rec_len <= 18432 && b.len() - 5 >= rec_len && rec_len >= 4 {
        let total = 4 + ((b[6] as usize) << 16 | (b[7] as usize) << 8 | b[8] as usize);
        if total <= rec_len {
            let (mut cands, mut st) = parse_client_hello_snis(&b[5..5 + total]);
            // r50: a second complete ClientHello record in the
            // same flight (renegotiation-shaped / parser
            // differential) contributes its candidates too;
            // judging only the first let the second name ride.
            let mut rest = &b[5 + rec_len..];
            while rest.len() >= 5 && rest[0] == 0x16 {
                let rl = be16(&rest[3..5]) as usize;
                if rl > 18432 || rest.len() - 5 < rl || rl < 4 {
                    break;
                }
                let t2 = 4
                    + ((rest[6] as usize) << 16 | (rest[7] as usize) << 8 | rest[8] as usize);
                if t2 > rl {
                    break;
                }
                let (c2, st2) = parse_client_hello_snis(&rest[5..5 + t2]);
                if st2 == SniState::Ech && st != SniState::Ech {
                    // ECH anywhere: outer names are block-only.
                    st = SniState::Ech;
                }
                cands.add_all(&c2);
                if st == SniState::None && !cands.first.is_empty() {
                    st = SniState::Found;
                }
                rest = &rest[5 + rl..];
            }
            return (cands, st);
        }
    }
    // Reassemble the handshake payload across records.
    let mut hs: Vec<u8> = Vec::new();
    while b.len() >= 5 {
        // r49: a TLS 1.3 middlebox-compat ChangeCipherSpec record
        // (0x14, 1 byte) interleaved between ClientHello
        // fragments used to end reassembly as None (allow pin).
        // Skip it; it carries no handshake bytes.
        if b[0] == 0x14 {
            let rec_len = be16(&b[3..5]) as usize;
            if rec_len > 18432 {
                return (Candidates::new(), SniState::None);
            }
            if b.len() - 5 < rec_len {
                return (Candidates::new(), SniState::NeedMore);
            }
            b = &b[5 + rec_len..];
            continue;
        }
        if b[0] != 0x16 {
            return (Candidates::new(), SniState::None);
        }
        let rec_len = be16(&b[3..5]) as usize;
        if rec_len > 18432 {
            return (Candidates::new(), SniState::None);
        }
        if b.len() - 5 < rec_len {
            return (Candidates::new(), SniState::NeedMore);
        }
        hs.extend_from_slice(&b[5..5 + rec_len]);
        b = &b[5 + rec_len..];
        if hs.len() >= 4 {
            let total = 4 + ((hs[1] as usize) << 16 | (hs[2] as usize) << 8 | hs[3] as usize);
            if total > 65536 {
                return (Candidates::new(), SniState::None);
            }
            if hs.len() >= total {
                hs.truncate(total);
                break;
            }
        }
        if b.is_empty() {
            return (Candidates::new(), SniState::NeedMore);
        }
    }
    if hs.len() < 4 {
        return (Candidates::new(), SniState::NeedMore);
    }
    let total = 4 + ((hs[1] as usize) << 16 | (hs[2] as usize) << 8 | hs[3] as usize);
    if hs.len() < total {
        return (Candidates::new(), SniState::NeedMore);
    }
    parse_client_hello_snis(&hs[..total])
}

/// Parse a complete ClientHello handshake message.
pub fn parse_client_hello_sni(b: &[u8]) -> (String, SniState) {
    let (cands, st) = parse_client_hello_snis(b);
    (cands.first, st)
}

/// [`parse_client_hello_sni`] plus additional distinct candidates.
pub fn parse_client_hello_snis(b: &[u8]) -> (Candidates, SniState) {
    // Handshake: type(1) length(3) version(2) random(32). From
    // here the hello is complete, so every structural failure is
    // None, never NeedMore.
    if b.len() < 4 + 2 + 32 || b[0] != 0x01 {
        return (Candidates::new(), SniState::None);
    }
    let mut off = 4 + 2 + 32;
    if off + 1 > b.len() {
        return (Candidates::new(), SniState::None);
    }
    let sid_len = b[off] as usize;
    off += 1 + sid_len;
    if off + 2 > b.len() {
        return (Candidates::new(), SniState::None);
    }
    let cs_len = be16(&b[off..off + 2]) as usize;
    off += 2 + cs_len;
    if off + 1 > b.len() {
        return (Candidates::new(), SniState::None);
    }
    let cm_len = b[off] as usize;
    off += 1 + cm_len;
    if off + 2 > b.len() {
        return (Candidates::new(), SniState::None);
    }
    let ext_total = be16(&b[off..off + 2]) as usize;
    off += 2;
    let mut end = off + ext_total;
    if end > b.len() {
        // r49: extension block claims more than the (complete)
        // handshake holds. Clamp and scan what is there; a name
        // fully inside is judged, a truncated one is not.
        end = b.len();
    }
    // fix54r46: scan ALL extensions — ECH (0xfe0d) may come after
    // server_name, and its presence invalidates the outer name.
    let mut cands = Candidates::new();
    let mut ech = false;
    while off + 4 <= end {
        let etype = be16(&b[off..off + 2]);
        let elen = be16(&b[off + 2..off + 4]) as usize;
        off += 4;
        if off + elen > end {
            break; // r48: malformed tail must not discard a name already read
        }
        match etype {
            ECH_EXTENSION_TYPE | ECH_LEGACY_EXTENSION_TYPE => {
                ech = true; // r48: keep scanning; outer name returned for block-only judging
            }
            0 => {
                // server_name
                let found = parse_server_name_list_all(&b[off..off + elen]);
                cands.add_all(&found);
            }
            _ => {}
        }
        off += elen;
    }
    if ech {
        // r48 GREASE ECH: without ECH config clients send a
        // GREASE extension and the outer name IS the real name.
        // Return it with Ech so callers judge block-only (never
        // allow/learn on it; unblocked still goes to IP fallback).
        return (cands, SniState::Ech);
    }
    if !cands.first.is_empty() {
        return (cands, SniState::Found);
    }
    (Candidates::new(), SniState::None) // complete hello, no SNI (IP literal / ...)
}

pub fn parse_server_name_list(b: &[u8]) -> Option<String> {
    let cands = parse_server_name_list_all(b);
    if cands.first.is_empty() {
        None
    } else {
        Some(cands.first)
    }
}

/// Every valid host_name entry in a server_name extension (r49:
/// the old parser returned the first and, worse, an invalid
/// first entry hid a valid later one).
pub fn parse_server_name_list_all(b0: &[u8]) -> Candidates {
    // list length(2), then entries: type(1) name length(2) name
    let mut cands = Candidates::new();
    if b0.len() < 2 {
        return cands;
    }
    let list_len = be16(&b0[0..2]) as usize;
    let mut b = &b0[2..];
    if list_len < b.len() {
        b = &b[..list_len];
    }
    while b.len() >= 3 {
        let ntype = b[0];
        let nlen = be16(&b[1..3]) as usize;
        b = &b[3..];
        if nlen > b.len() {
            break;
        }
        if ntype == 0 {
            // r50: normalise the differentials some stacks route
            // by: root trailing dots (r46), a leading "*." and a
            // ":port" suffix — all three used to make the
            // candidate unusable and unjudged.
            if let Some(name) = clean_sni_name(&b[..nlen]) {
                cands.add(&name);
                if cands.extra.len() >= 7 {
                    break;
                }
            }
        }
        b = &b[nlen..];
    }
    cands
}
