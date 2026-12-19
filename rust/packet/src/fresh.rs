//! Single-packet payload classification (TLS SNI vs HTTP Host vs
//! split-start) and the DoT/DoQ port rules. Port of Go
//! `freshParse`/`freshCandidates`/`freshIncompleteStart` in
//! `main.go` and the port tables in `rules.go`.
//!
//! DoT: TCP/853 (and DoQ-alt UDP/784) carry a plain TLS
//! ClientHello whose SNI names the resolver; judging is by the
//! DoH/DoT endpoint table only (never the ad blocklist, never
//! the ECH IP fallback, never IP learning — that policy lives in
//! the daemon, the parsing is [`parse_dot_sni`] /
//! [`fresh_parse`]). Plain HTTP on 853/784 is not judged.

use crate::http::{looks_http_prefix, parse_http_hosts_state, HttpHostState};
use crate::ip::PktInfo;
use crate::name::Candidates;
use crate::tls::{parse_tls_server_names_state, SniState};

/// TCP 853 (DNS over TLS). Queued only when DOT_FILTER is on.
pub const DOT_PORT: u16 = 853;
/// Pre-RFC-9250 DoQ port (draft era, still used by some
/// clients/resolvers). r50: queued and judged exactly like 853 —
/// only under DOT_FILTER (QUIC mode 2), DoH endpoint table only.
pub const DOQ_ALT_PORT: u16 = 784;

/// DoT/DoQ endpoint ports judged by the DoH table only
/// (r50: 853 + 784).
pub fn is_dot_port(p: u16) -> bool {
    p == DOT_PORT || p == DOQ_ALT_PORT
}

/// TCP destination ports carrying TLS (or plain HTTP on 80) that
/// the SNI handler knows how to inspect. Go `sniPorts`.
pub const SNI_PORTS: &[u16] = &[
    443, 8443, 80, 2053, 2083, 2087, 2096, 8080, 8888, 9443, 8000, 8081, 9000, 3128,
];

pub fn is_sni_port(p: u16) -> bool {
    SNI_PORTS.contains(&p)
}

/// Alt-HTTPS ports (ECH IP fallback / DoH CIDR scope). Go
/// `isHTTPSPort`.
pub fn is_https_port(p: u16) -> bool {
    matches!(p, 443 | 8443 | 2053 | 2083 | 2087 | 2096 | 9443)
}

/// Probe-buffer cap for split ClientHello/HTTP reassembly
/// (fix54r33: PQ/ECH hellos exceed the old 2KB cap).
pub const PROBE_MAX_BYTES: usize = 8192;

/// Parse the SNI of a DoT/DoQ ClientHello payload. Same parser
/// as generic TLS; the port policy (endpoint table only) is the
/// caller's. Returns candidates + tri-state so split hellos can
/// go to the probe buffer.
pub fn parse_dot_sni(payload: &[u8]) -> (Candidates, SniState) {
    parse_tls_server_names_state(payload)
}

/// Classification of one packet payload with no probe buffer
/// involved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshKind {
    /// Complete/no-name or not a handshake start.
    NoName,
    /// Complete ClientHello/HTTP candidate set.
    Got,
    /// ECH outer names (block-only judging).
    Ech,
    /// Split hello/request: probe buffer.
    NeedMore,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshParse {
    pub candidates: Candidates,
    pub kind: FreshKind,
    /// Only a ClientHello-shaped (or split-header / split-HTTP)
    /// start counts; encrypted mid-stream records do not. Such
    /// packets fall through to the probe buffer instead of
    /// stamping a pinned verdict on segment one (r50).
    pub incomplete: bool,
}

/// Extract a complete ClientHello SNI / HTTP host candidate set
/// from a single packet payload (r49), or report that the
/// payload is a split start (`NeedMore` + `incomplete`) or
/// carries no judgeable name. One parse serves both the cached
/// tuple re-judgement check and the direct-decode fast path.
pub fn fresh_parse(pi: &PktInfo) -> FreshParse {
    let payload = pi.payload;
    let no_name = FreshParse {
        candidates: Candidates::new(),
        kind: FreshKind::NoName,
        incomplete: false,
    };
    if payload.is_empty() {
        return no_name;
    }
    if payload[0] == 0x16 {
        if payload.len() < 6 {
            // Record header itself split.
            return FreshParse {
                candidates: Candidates::new(),
                kind: FreshKind::NeedMore,
                incomplete: true,
            };
        }
        let (cands, st) = parse_tls_server_names_state(payload);
        return match st {
            SniState::Found => FreshParse {
                candidates: cands,
                kind: FreshKind::Got,
                incomplete: false,
            },
            SniState::Ech => FreshParse {
                candidates: cands,
                kind: FreshKind::Ech,
                incomplete: false,
            },
            SniState::NeedMore => FreshParse {
                candidates: Candidates::new(),
                kind: FreshKind::NeedMore,
                incomplete: payload[5] == 0x01,
            },
            SniState::None => no_name,
        };
    }
    if is_dot_port(pi.dst_port) {
        return no_name; // plain HTTP on 853/784 is not judged
    }
    if payload.len() <= PROBE_MAX_BYTES && !looks_http_prefix(payload) {
        return no_name;
    }
    let (cands, st) = parse_http_hosts_state(payload);
    match st {
        HttpHostState::Found => FreshParse {
            candidates: cands,
            kind: FreshKind::Got,
            incomplete: false,
        },
        // r191: 候选随 NeedMore 带回 (含 h2c 标记), 守护层
        // 可据标记不钉 allow; 探针路径照旧重解析整缓冲。
        HttpHostState::NeedMore => FreshParse {
            candidates: cands,
            kind: FreshKind::NeedMore,
            incomplete: true,
        },
        HttpHostState::None => no_name,
    }
}

/// `fresh_parse`'s r49 shape: candidates only for a definitively
/// complete set. Returns (candidates, ech, got).
pub fn fresh_candidates(pi: &PktInfo) -> (Candidates, bool, bool) {
    let fp = fresh_parse(pi);
    match fp.kind {
        FreshKind::Got => {
            let got = !fp.candidates.first.is_empty();
            (fp.candidates, false, got)
        }
        FreshKind::Ech => {
            let got = !fp.candidates.first.is_empty() || !fp.candidates.extra.is_empty();
            (fp.candidates, true, got)
        }
        _ => (Candidates::new(), false, false),
    }
}

/// Whether a packet on a cached tuple begins a new ClientHello /
/// HTTP request split across segments (r50).
pub fn fresh_incomplete_start(pi: &PktInfo) -> bool {
    fresh_parse(pi).incomplete
}
