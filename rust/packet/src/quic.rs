//! QUIC (UDP/443) Initial parsing. Port of Go `quic.go`.
//!
//! QUIC's SNI lives in the Initial packet's CRYPTO frames and is
//! encrypted, but RFC 9001 §5.2 derives the client Initial keys
//! from the plaintext DCID and a fixed salt, so the ClientHello
//! SNI is visible without decrypting the session. Pure functions
//! over one UDP payload; no nfqueue/iptables.
//!
//! Supports QUIC v1 (RFC 9000/9001) and v2 (RFC 9369: different
//! salt, labels, version and packet-type mapping).

use std::collections::BTreeMap;

use crate::crypto::{aes128_gcm_open, hkdf_expand_label, hkdf_extract, Aes128};
use crate::name::Candidates;
use crate::tls::{parse_server_name_list_all, ECH_EXTENSION_TYPE, ECH_LEGACY_EXTENSION_TYPE};

/// RFC 9001 §5.2 v1 salt.
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
/// RFC 9369 v2 salt (fix54r33).
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];
pub const QUIC_V2_VERSION: u32 = 0x6b3343cf;

/// CRYPTO frame segments: offset -> bytes. (Go used a map; a
/// BTreeMap keeps iteration deterministic, which the r50
/// first-wins merge relies on for reproducible assembly.)
pub type CryptoSegs = BTreeMap<u64, Vec<u8>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicError {
    /// Not a long-header Initial packet.
    NotQuic,
    /// Packet too short.
    Short,
    /// No server_name in ClientHello (or hello still fragmented).
    NoSni,
    /// Unsupported version.
    BadVersion,
    /// Header protection / decrypt failed.
    DecryptFail,
    /// ECH extension (0xfe0d) in the ClientHello — outer SNI is
    /// only the public name; do not judge/learn it as an allow,
    /// fall back to the IP verdict cache (fix54r46). Carried
    /// separately in [`QuicParse::Ech`] when candidates exist.
    Ech,
}

impl std::fmt::Display for QuicError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            QuicError::NotQuic => "quic: not a long-header initial packet",
            QuicError::Short => "quic: packet too short",
            QuicError::NoSni => "quic: no server_name in client hello",
            QuicError::BadVersion => "quic: unsupported version",
            QuicError::DecryptFail => "quic: header protection / decrypt failed",
            QuicError::Ech => "quic: encrypted client hello",
        };
        f.write_str(s)
    }
}
impl std::error::Error for QuicError {}

/// Result of parsing a (possibly coalesced) QUIC datagram.
/// Mirrors Go `ParseInitialCryptoAll`'s (sni, extra, segs, err):
/// `Ech` and `NoSni` still carry the CRYPTO segments so the
/// caller can reassemble a ClientHello split across Initials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicParse {
    Sni { candidates: Candidates, segs: CryptoSegs },
    Ech { candidates: Candidates, segs: CryptoSegs },
    /// An Initial decrypted but no SNI (yet): `segs` non-empty
    /// means the hello may still be incomplete — distinguish via
    /// [`client_hello_complete`] on the assembled prefix.
    NoSni { segs: CryptoSegs },
    /// No Initial could be decrypted at all; caller fail-opens.
    Err(QuicError),
}

impl QuicParse {
    pub fn candidates(&self) -> Option<&Candidates> {
        match self {
            QuicParse::Sni { candidates, .. } | QuicParse::Ech { candidates, .. } => {
                Some(candidates)
            }
            _ => None,
        }
    }
    pub fn segs(&self) -> Option<&CryptoSegs> {
        match self {
            QuicParse::Sni { segs, .. }
            | QuicParse::Ech { segs, .. }
            | QuicParse::NoSni { segs } => Some(segs),
            QuicParse::Err(_) => None,
        }
    }
}

/// QUIC variable-length integer (RFC 9000 §16). Returns
/// (value, bytes consumed).
pub fn read_varint(b: &[u8]) -> Result<(u64, usize), QuicError> {
    if b.is_empty() {
        return Err(QuicError::Short);
    }
    let n = 1usize << (b[0] >> 6);
    if b.len() < n {
        return Err(QuicError::Short);
    }
    let mut v = (b[0] & 0x3f) as u64;
    for i in 1..n {
        v = v << 8 | b[i] as u64;
    }
    Ok((v, n))
}

/// Extract the SNI from a QUIC Initial in one UDP payload.
/// fix54r37: coalesced datagrams are walked packet by packet —
/// a leading non-Initial (0-RTT/Handshake) is skipped by its
/// length field, and CRYPTO segments from multiple Initials are
/// merged before assembling the ClientHello. On ECH the outer
/// name is returned with `Err(QuicError::Ech)` (Go semantics).
pub fn parse_initial_sni(pkt: &[u8]) -> (String, Option<QuicError>) {
    match parse_initial_crypto_all(pkt) {
        QuicParse::Sni { candidates, .. } => (candidates.first, None),
        QuicParse::Ech { candidates, .. } => (candidates.first, Some(QuicError::Ech)),
        QuicParse::NoSni { .. } => (String::new(), Some(QuicError::NoSni)),
        QuicParse::Err(e) => (String::new(), Some(e)),
    }
}

/// [`parse_initial_sni`] plus every additional distinct
/// server_name candidate and the CRYPTO segments (for cross-
/// packet reassembly: a ClientHello split over two Initials
/// only judges once the segments are merged).
pub fn parse_initial_crypto_all(pkt: &[u8]) -> QuicParse {
    let mut segs: CryptoSegs = BTreeMap::new();
    let mut last_err: Option<QuicError> = None;
    let mut saw_initial = false;
    let mut off = 0usize;
    while off < pkt.len() {
        let (outcome, consumed) = parse_one_initial_all(&pkt[off..]);
        match outcome {
            QuicParse::Sni { .. } | QuicParse::Ech { .. } => return outcome,
            QuicParse::NoSni { segs: got } => {
                saw_initial = true;
                merge_crypto_segs(&mut segs, &got); // r50 first-wins on overlap
                last_err = Some(QuicError::NoSni);
            }
            QuicParse::Err(e) => {
                last_err = Some(e);
            }
        }
        if consumed == 0 || off + consumed >= pkt.len() {
            break;
        }
        off += consumed;
    }
    if saw_initial {
        // Merged segments may now assemble the whole hello
        // (coalesced pair of Initials, half each).
        let assembled = assemble_crypto(&segs, crypto_max_end(&segs));
        return match sni_candidates_from_client_hello(&assembled) {
            Ok(candidates) => QuicParse::Sni { candidates, segs },
            Err(QuicError::Ech) => {
                let (candidates, _) = sni_candidates_from_client_hello_ech(&assembled);
                QuicParse::Ech { candidates, segs }
            }
            Err(_) => QuicParse::NoSni { segs },
        };
    }
    QuicParse::Err(last_err.unwrap_or(QuicError::Short))
}

/// Scan the long headers of a (possibly coalesced) datagram and
/// report whether it carries an Initial and/or a 0-RTT packet
/// (r49). Header-only: no decryption, stops at the first
/// short-header / unknown-version packet it cannot skip. The
/// handler uses it to (a) never serve an Initial from the flow
/// cache — a new connection reusing the 5-tuple must be judged
/// on its own SNI — and (b) spot standalone 0-RTT early data
/// arriving before any Initial was judged.
pub fn quic_datagram_kinds(pkt: &[u8]) -> (bool, bool) {
    let (mut initial, mut zero_rtt) = (false, false);
    let mut off = 0usize;
    while off < pkt.len() {
        let p = &pkt[off..];
        if p.len() < 7 || p[0] & 0xc0 != 0xc0 {
            return (initial, zero_rtt);
        }
        let ver = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
        if ver != 1 && ver != QUIC_V2_VERSION {
            return (initial, zero_rtt);
        }
        let typ = (p[0] >> 4) & 0x03;
        let (is_init, retry) = quic_is_initial(ver, typ);
        if is_init {
            initial = true;
        } else if !retry {
            // v1 type 1 = 0-RTT, v2 type 2 = 0-RTT; the other
            // non-Initial type is Handshake.
            if (ver == 1 && typ == 1) || (ver == QUIC_V2_VERSION && typ == 2) {
                zero_rtt = true;
            }
        }
        let consumed = skip_long_header(p, retry);
        if is_init {
            // Initial length field sits after DCID/SCID/token;
            // skip_long_header does not know the token. The
            // caller only needs "an Initial is present" plus any
            // 0-RTT before it, so stop here.
            return (initial, zero_rtt);
        }
        if consumed == 0 || off + consumed >= pkt.len() {
            return (initial, zero_rtt);
        }
        off += consumed;
    }
    (initial, zero_rtt)
}

/// r201: 未知版本 QUIC 长头 (draft/gQUIC/未来版) 形态识别。
/// 只认强形态: 长头固定位 + 版本非 0/1/v2 + DCID 8..20 +
/// SCID <=20 + 包长 >=512 (Initial 填充形态), 防随机 UDP 误伤。
pub fn quic_unknown_version_long_header(pkt: &[u8]) -> bool {
    if pkt.len() < 512 || pkt[0] & 0xc0 != 0xc0 {
        return false;
    }
    let ver = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    if ver == 0 || ver == 1 || ver == QUIC_V2_VERSION {
        return false;
    }
    let dcid_len = pkt[5] as usize;
    if !(8..=20).contains(&dcid_len) || pkt.len() < 6 + dcid_len + 1 {
        return false;
    }
    let scid_len = pkt[6 + dcid_len] as usize;
    scid_len <= 20
}

pub fn crypto_max_end(segs: &CryptoSegs) -> u64 {
    segs.iter()
        .map(|(off, seg)| off + seg.len() as u64)
        .max()
        .unwrap_or(0)
}

/// Whether the assembled CRYPTO prefix holds a whole ClientHello
/// handshake message. Complete + no SNI = ECH/no-SNI verdict;
/// incomplete = fragments still pending, do not cache an allow.
pub fn client_hello_complete(b: &[u8]) -> bool {
    if b.len() < 4 || b[0] != 0x01 {
        return false;
    }
    let total = 4 + ((b[1] as usize) << 16 | (b[2] as usize) << 8 | b[3] as usize);
    total <= 65536 && b.len() >= total
}

/// Long-header type mapping (v1: 0=Initial 1=0-RTT 2=Handshake
/// 3=Retry; v2 RFC 9369: 1=Initial 2=0-RTT 3=Handshake 0=Retry).
/// Returns (initial, retry).
pub fn quic_is_initial(ver: u32, typ: u8) -> (bool, bool) {
    if ver == QUIC_V2_VERSION {
        (typ == 1, typ == 0)
    } else {
        (typ == 0, typ == 3)
    }
}

/// Bytes occupied by one non-Initial long-header packet per its
/// length field (0-RTT/Handshake have one, Retry fills the rest
/// of the datagram). 0 = cannot tell, caller gives up.
fn skip_long_header(pkt: &[u8], retry: bool) -> usize {
    if retry {
        return pkt.len();
    }
    if pkt.len() < 7 {
        return 0;
    }
    let dcid_len = pkt[5] as usize;
    if dcid_len > 20 || pkt.len() < 6 + dcid_len + 1 {
        return 0;
    }
    let mut p = 6 + dcid_len;
    let scid_len = pkt[p] as usize;
    p += 1;
    if scid_len > 20 || pkt.len() < p + scid_len + 1 {
        return 0;
    }
    p += scid_len;
    let (length, n) = match read_varint(&pkt[p..]) {
        Ok(v) => v,
        Err(_) => return 0,
    };
    p += n;
    if p as u64 + length > pkt.len() as u64 {
        return 0;
    }
    p + length as usize
}

/// Parse one packet at the head of `pkt`; returns the outcome
/// and bytes consumed (for walking coalesced datagrams).
fn parse_one_initial_all(pkt: &[u8]) -> (QuicParse, usize) {
    let err = |e: QuicError, consumed: usize| (QuicParse::Err(e), consumed);
    if pkt.is_empty() {
        return err(QuicError::Short, 0);
    }
    // Long header: 0x80 set; 0x40 is the fixed bit, also 1.
    if pkt[0] & 0xc0 != 0xc0 {
        return err(QuicError::NotQuic, 0);
    }
    if pkt.len() < 7 {
        return err(QuicError::Short, 0);
    }
    let ver = u32::from_be_bytes([pkt[1], pkt[2], pkt[3], pkt[4]]);
    let typ = (pkt[0] >> 4) & 0x03;
    let is_v2 = ver == QUIC_V2_VERSION;
    if ver == 0 {
        return err(QuicError::BadVersion, pkt.len()); // Version Negotiation fills the datagram
    }
    if ver != 1 && !is_v2 {
        // Unknown version: packet type/length layout untrusted,
        // cannot skip.
        return err(QuicError::BadVersion, 0);
    }
    let (initial, retry) = quic_is_initial(ver, typ);
    if !initial {
        // fix54r37: skip non-Initial by length, keep looking.
        return err(QuicError::NotQuic, skip_long_header(pkt, retry));
    }
    let dcid_len = pkt[5] as usize;
    // r50: dcid_len==0 is illegal for a client Initial (RFC 9000
    // requires >=8) but the keys still derive from the empty
    // DCID; a server that accepts it would have been unjudged.
    if dcid_len > 20 || pkt.len() < 6 + dcid_len + 1 {
        return err(QuicError::Short, 0);
    }
    let dcid = &pkt[6..6 + dcid_len];
    let mut p = 6 + dcid_len;
    let scid_len = pkt[p] as usize;
    p += 1;
    if scid_len > 20 || pkt.len() < p + scid_len + 1 {
        return err(QuicError::Short, 0);
    }
    p += scid_len;
    let (token_len, n) = match read_varint(&pkt[p..]) {
        Ok(v) => v,
        Err(e) => return err(e, 0),
    };
    p += n;
    if (pkt.len() as u64) < p as u64 + token_len {
        return err(QuicError::Short, 0);
    }
    p += token_len as usize;
    let (length, n) = match read_varint(&pkt[p..]) {
        Ok(v) => v,
        Err(e) => return err(e, 0),
    };
    p += n;
    if p >= pkt.len() {
        return err(QuicError::Short, 0);
    }
    let pn_offset = p;
    if (pkt.len() as u64) < pn_offset as u64 + 4 + 16 {
        return err(QuicError::Short, 0);
    }

    // Derive client Initial keys (RFC 9001 §5.2).
    let salt: &[u8; 20] = if is_v2 { &QUIC_V2_SALT } else { &QUIC_V1_SALT };
    // fix54r33 root cause: RFC 9001 §5.2 is two steps — the
    // "client in" intermediate secret must not be skipped, or
    // real Initials never decrypt.
    let initial_secret = hkdf_extract(salt, dcid);
    let client_secret = hkdf_expand_label(&initial_secret, "client in", 32);
    // r201: 静态标签去 format! 分配。
    let (kl, il, hl) = if is_v2 {
        ("quicv2 key", "quicv2 iv", "quicv2 hp")
    } else {
        ("quic key", "quic iv", "quic hp")
    };
    let key_full = hkdf_expand_label(&client_secret, kl, 16);
    let iv_full = hkdf_expand_label(&client_secret, il, 12);
    let hp_full = hkdf_expand_label(&client_secret, hl, 16);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    key.copy_from_slice(&key_full[..16]);
    iv.copy_from_slice(&iv_full[..12]);
    hp.copy_from_slice(&hp_full[..16]);

    // Remove header protection: mask = AES-ECB(hp, sample) where
    // sample is 16 bytes starting at pn_offset+4.
    let mut sample = [0u8; 16];
    sample.copy_from_slice(&pkt[pn_offset + 4..pn_offset + 4 + 16]);
    let mask = Aes128::new(&hp).encrypt_block(&sample);
    // fix54r3: pn length hides in the low 2 bits of the
    // protected first byte; unprotect before reading it.
    let pn_len = (((pkt[0] ^ mask[0]) & 0x03) + 1) as usize;
    if pn_offset + pn_len > pkt.len() {
        return err(QuicError::Short, 0);
    }
    let mut hdr = pkt[..pn_offset + pn_len].to_vec();
    hdr[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        hdr[pn_offset + i] ^= mask[1 + i];
    }
    let mut nonce = iv;
    for i in 0..pn_len {
        nonce[12 - pn_len + i] ^= hdr[pn_offset + i];
    }
    let end = pn_offset as u64 + length;
    if end > pkt.len() as u64 || end < (pn_offset + pn_len) as u64 {
        return err(QuicError::Short, 0);
    }
    let end = end as usize;
    let plain = match aes128_gcm_open(&key, &nonce, &pkt[pn_offset + pn_len..end], &hdr) {
        Some(p) => p,
        None => {
            // Still report consumed: a coalesced Initial behind
            // this one can be tried.
            return err(QuicError::DecryptFail, pn_offset + length as usize);
        }
    };

    // fix54r33: CRYPTO frames reassemble by offset (multiple /
    // out-of-order / fragmented), ACK frames are skipped
    // properly, anything else stops the scan. Only the
    // contiguous prefix is assembled; a complete ClientHello
    // is required to judge.
    let consumed = pn_offset + length as usize;
    let mut segs: CryptoSegs = BTreeMap::new();
    let mut max_end: u64 = 0;
    let mut i = 0usize;
    let finish = |segs: CryptoSegs, max_end: u64| -> (QuicParse, usize) {
        let assembled = assemble_crypto(&segs, max_end);
        let outcome = match sni_candidates_from_client_hello(&assembled) {
            Ok(candidates) => QuicParse::Sni { candidates, segs },
            Err(QuicError::Ech) => {
                let (candidates, _) = sni_candidates_from_client_hello_ech(&assembled);
                QuicParse::Ech { candidates, segs }
            }
            Err(_) => QuicParse::NoSni { segs },
        };
        (outcome, consumed)
    };
    while i < plain.len() {
        let ft = plain[i];
        i += 1;
        match ft {
            0x00 | 0x01 => {} // PADDING / PING
            0x02 | 0x03 => {
                // ACK / ACK+ECN: largest,delay,range_count,
                // first_range,[gap,len]* (+3 ECN counts)
                let mut ok = true;
                let mut ranges: u64 = 0;
                for k in 0..4 {
                    match read_varint(&plain[i..]) {
                        Ok((v, n)) => {
                            i += n;
                            if k == 2 {
                                ranges = v;
                            }
                        }
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                let mut r = 0u64;
                while ok && r < ranges {
                    for _ in 0..2 {
                        match read_varint(&plain[i..]) {
                            Ok((_, n)) => i += n,
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    r += 1;
                }
                if ok && ft == 0x03 {
                    for _ in 0..3 {
                        match read_varint(&plain[i..]) {
                            Ok((_, n)) => i += n,
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                }
                if !ok {
                    return finish(segs, max_end);
                }
            }
            0x06 => {
                // CRYPTO
                let (off, n1) = match read_varint(&plain[i..]) {
                    Ok(v) => v,
                    Err(_) => return (QuicParse::NoSni { segs }, consumed),
                };
                i += n1;
                let (ln, n2) = match read_varint(&plain[i..]) {
                    Ok(v) => v,
                    Err(_) => return (QuicParse::NoSni { segs }, consumed),
                };
                i += n2;
                if (plain.len() as u64) < i as u64 + ln || off > 65536 || ln > 65536 {
                    return (QuicParse::NoSni { segs }, consumed);
                }
                // r50: first copy wins (see merge_crypto_segs)
                segs.entry(off)
                    .or_insert_with(|| plain[i..i + ln as usize].to_vec());
                if off + ln > max_end {
                    max_end = off + ln;
                }
                i += ln as usize;
            }
            _ => return finish(segs, max_end),
        }
    }
    finish(segs, max_end)
}

/// Merge `src` CRYPTO segments into `dst` with
/// first-received-wins on overlapping bytes (r50). Overlapping
/// CRYPTO data must be identical per RFC 9000; when a crafted
/// second copy disagrees (allowed SNI over blocked SNI), stacks
/// that keep the first copy were judged on the second here.
/// Only the uncovered sub-ranges of each src segment are added.
pub fn merge_crypto_segs(dst: &mut CryptoSegs, src: &CryptoSegs) {
    for (off, seg) in src {
        // Subtract dst coverage from [off, off+len(seg)).
        let mut spans: Vec<(u64, u64)> = vec![(*off, *off + seg.len() as u64)];
        for (doff, dseg) in dst.iter() {
            let (dlo, dhi) = (*doff, *doff + dseg.len() as u64);
            let mut next = Vec::new();
            for (lo, hi) in spans {
                if dhi <= lo || dlo >= hi {
                    next.push((lo, hi));
                    continue;
                }
                if dlo > lo {
                    next.push((lo, dlo));
                }
                if dhi < hi {
                    next.push((dhi, hi));
                }
            }
            spans = next;
            if spans.is_empty() {
                break;
            }
        }
        for (lo, hi) in spans {
            dst.insert(
                lo,
                seg[(lo - off) as usize..(hi - off) as usize].to_vec(),
            );
        }
    }
}

/// Assemble the contiguous CRYPTO prefix starting at offset 0
/// (r50: overlapping segments first-received-wins, segments
/// filled in offset order — deterministic). Empty when there are
/// no segments or `max_end` is absurd (>64KiB).
pub fn assemble_crypto(segs: &CryptoSegs, max_end: u64) -> Vec<u8> {
    if segs.is_empty() || max_end > 65536 {
        return Vec::new();
    }
    // Common case: one CRYPTO segment at offset 0.
    if segs.len() == 1 {
        if let Some(seg) = segs.get(&0) {
            return seg.clone();
        }
    }
    let mut buf = vec![0u8; max_end as usize];
    let mut filled = vec![false; max_end as usize];
    for (off, seg) in segs.iter() {
        for (j, &b) in seg.iter().enumerate() {
            let idx = *off as usize + j;
            if idx < max_end as usize && !filled[idx] {
                buf[idx] = b;
                filled[idx] = true;
            }
        }
    }
    let mut n = 0usize;
    while n < max_end as usize && filled[n] {
        n += 1;
    }
    buf.truncate(n);
    buf
}

/// SNI candidates from a TLS ClientHello (handshake message).
/// `Err(QuicError::Ech)` means the ECH extension is present —
/// use [`sni_candidates_from_client_hello_ech`] to also get the
/// outer candidates for block-only judging.
pub fn sni_candidates_from_client_hello(b: &[u8]) -> Result<Candidates, QuicError> {
    let (cands, err) = sni_candidates_from_client_hello_ech(b);
    match err {
        None => Ok(cands),
        Some(e) => Err(e),
    }
}

/// As [`sni_candidates_from_client_hello`], but ECH returns the
/// outer candidates alongside the error (r48 block-only judging).
///
/// Aligns two QUIC-only discards with the TCP parser: a
/// malformed extension tail no longer throws away a name already
/// read, and an extension block overclaiming its length in a
/// COMPLETE hello is clamped instead of returning NoSni. An
/// incomplete hello (CRYPTO fragment still pending) keeps
/// returning NoSni so no allow verdict is pinned before a later
/// fragment can reveal an ECH extension.
pub fn sni_candidates_from_client_hello_ech(
    b: &[u8],
) -> (Candidates, Option<QuicError>) {
    let no_sni = (Candidates::new(), Some(QuicError::NoSni));
    if b.len() < 4 || b[0] != 0x01 {
        return no_sni; // handshake type = client_hello
    }
    let complete = client_hello_complete(b);
    let mut p = 4usize; // skip handshake header (1 type + 3 length)
    let skip = |p: &mut usize, n: usize| -> bool {
        *p += n;
        *p <= b.len()
    };
    if !skip(&mut p, 2 + 32) {
        return no_sni; // legacy_version + random
    }
    if p >= b.len() {
        return no_sni;
    }
    let sid_len = b[p] as usize;
    if !skip(&mut p, 1 + sid_len) {
        return no_sni;
    }
    if p + 2 > b.len() {
        return no_sni;
    }
    let cs_len = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    if !skip(&mut p, 2 + cs_len) {
        return no_sni;
    }
    if p >= b.len() {
        return no_sni;
    }
    let comp_len = b[p] as usize;
    if !skip(&mut p, 1 + comp_len) {
        return no_sni;
    }
    if p + 2 > b.len() {
        return no_sni;
    }
    let ext_total = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    let mut end_ext = p + ext_total;
    if end_ext > b.len() {
        if !complete {
            return no_sni; // fragment pending: wait
        }
        end_ext = b.len(); // complete hello, overclaimed ext block: clamp
    }
    let mut cands = Candidates::new();
    let mut ech = false;
    while p + 4 <= end_ext {
        let et = u16::from_be_bytes([b[p], b[p + 1]]);
        let el = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        p += 4;
        if p + el > end_ext {
            break; // r49: malformed tail must not discard a name already read
        }
        match et {
            ECH_EXTENSION_TYPE | ECH_LEGACY_EXTENSION_TYPE => ech = true, // r48/r191: keep outer name for block-only judging
            0 => {
                let found = parse_server_name_list_all(&b[p..p + el]);
                cands.add_all(&found);
            }
            _ => {}
        }
        p += el;
    }
    if ech {
        return (cands, Some(QuicError::Ech));
    }
    if !cands.first.is_empty() {
        return (cands, None);
    }
    no_sni
}
