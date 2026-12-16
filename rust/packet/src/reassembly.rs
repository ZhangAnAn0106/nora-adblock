//! Per-flow reassembly buffers feeding the parsers: TCP DNS
//! length-prefixed frames split across segments (r49) and QUIC
//! CRYPTO segments split across Initials. Port of Go
//! `dnsTCPBuffer` / `quicProbeBuffer` in `main.go`, minus the
//! mutex/clock: callers pass `now` as monotonic seconds and own
//! any locking. Bounds and eviction mirror Go exactly.

use std::collections::HashMap;

use crate::quic::{assemble_crypto, crypto_max_end, merge_crypto_segs, CryptoSegs};

// ---------- TCP DNS stream reassembly (r49) ----------
//
// DNS-over-TCP frames are length-prefixed, but a frame may be
// split across TCP segments (small MSS, deliberate 1-byte
// writes). Judging only complete frames inside one packet let a
// blocked query split across segments through unjudged. This
// buffer reassembles the byte stream per flow (sequence-aware),
// hands each completed frame to the judge exactly once, and
// keeps the partial tail. Dropping the segment that completes a
// blocked frame prevents the query from ever reaching the
// resolver whole. A single frame over the cap is skipped
// byte-counted (never buffered) so later pipelined frames on
// the same connection still get judged.

pub const DNS_TCP_MAX_FLOWS: usize = 512;
pub const DNS_TCP_MAX_FRAME: usize = 16384;
pub const DNS_TCP_TTL_SECS: u64 = 30;

struct DnsTcpEntry {
    seq: u32, // next expected sequence number
    buf: Vec<u8>, // partial frame bytes (length prefix included)
    skip: usize, // bytes of an over-cap frame still to discard
    exp: u64,
    first: u64,
}

#[derive(Default)]
pub struct DnsTcpBuffer {
    m: HashMap<String, DnsTcpEntry>,
}

impl DnsTcpBuffer {
    pub fn new() -> Self {
        DnsTcpBuffer {
            m: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.m.len()
    }
    pub fn is_empty(&self) -> bool {
        self.m.is_empty()
    }

    /// Add one segment; returns (completed frames, give_up).
    /// `give_up=true` means the stream cannot be resynchronised
    /// (sequence gap, expired entry): the caller accepts the
    /// packet unjudged and the next segment starts a fresh
    /// entry — fail-open, as before.
    pub fn append(
        &mut self,
        key: &str,
        seq: u32,
        payload0: &[u8],
        now: u64,
    ) -> (Vec<Vec<u8>>, bool) {
        let mut payload = payload0;
        if !self.m.contains_key(key) {
            if self.m.len() >= DNS_TCP_MAX_FLOWS {
                self.evict(now);
            }
            self.m.insert(
                key.to_string(),
                DnsTcpEntry {
                    seq,
                    buf: Vec::new(),
                    skip: 0,
                    exp: now + DNS_TCP_TTL_SECS,
                    first: now,
                },
            );
        } else if now > self.m[key].exp {
            self.m.remove(key);
            return (Vec::new(), true);
        }
        let e = self.m.get_mut(key).unwrap();
        let diff = seq.wrapping_sub(e.seq) as i32;
        match diff.cmp(&0) {
            std::cmp::Ordering::Equal => {}
            std::cmp::Ordering::Greater => {
                self.m.remove(key); // gap: missing bytes will not be judged around
                return (Vec::new(), true);
            }
            std::cmp::Ordering::Less => {
                let back = (-(diff as i64)) as usize;
                if back >= payload.len() {
                    return (Vec::new(), false); // pure retransmit
                }
                payload = &payload[back..]; // overlap: only the new tail
            }
        }
        let e = self.m.get_mut(key).unwrap();
        e.seq = e.seq.wrapping_add(payload.len() as u32);
        e.exp = now + DNS_TCP_TTL_SECS;
        let mut frames = Vec::new();
        while !payload.is_empty() {
            if e.skip > 0 {
                let n = e.skip.min(payload.len());
                e.skip -= n;
                payload = &payload[n..];
                continue;
            }
            // Buffer only up to the end of the current frame.
            let mut want = if e.buf.len() >= 2 {
                2 + u16::from_be_bytes([e.buf[0], e.buf[1]]) as usize - e.buf.len()
            } else {
                2 - e.buf.len()
            };
            if want > payload.len() {
                want = payload.len();
            }
            e.buf.extend_from_slice(&payload[..want]);
            payload = &payload[want..];
            if e.buf.len() >= 2 {
                let frame_len = u16::from_be_bytes([e.buf[0], e.buf[1]]) as usize;
                if frame_len == 0 {
                    // r61: a zero-length frame used to give up on
                    // the whole segment (fail-open), so prefixing
                    // 00 00 smuggled the real query past judging.
                    // It is exactly 2 bytes: skip it and keep
                    // framing the rest of the stream.
                    e.buf.clear();
                    continue;
                }
                if frame_len > DNS_TCP_MAX_FRAME {
                    e.skip = 2 + frame_len - e.buf.len();
                    e.buf.clear();
                    continue;
                }
                if e.buf.len() == 2 + frame_len {
                    frames.push(e.buf[2..].to_vec());
                    e.buf.clear();
                }
            }
        }
        (frames, false)
    }

    fn evict(&mut self, now: u64) {
        self.m.retain(|_, v| now <= v.exp);
        if let Some(oldest) = self
            .m
            .iter()
            .min_by(|a, b| a.1.first.cmp(&b.1.first).then(a.0.cmp(b.0)))
            .map(|(k, _)| k.clone())
        {
            self.m.remove(&oldest);
        }
    }

    /// Forget a flow (r49): after a blocked frame's segment is
    /// RST/dropped, a retransmit of that segment must be
    /// re-judged, not waved through as already-consumed.
    pub fn drop_flow(&mut self, key: &str) {
        self.m.remove(key);
    }

    pub fn clear(&mut self) {
        self.m.clear();
    }

    pub fn sweep(&mut self, now: u64) {
        self.m.retain(|_, v| now <= v.exp);
    }
}

// ---------- QUIC CRYPTO probe buffer ----------
//
// A ClientHello split across two Initial packets: neither alone
// assembles, so segments accumulate per flow until the hello
// completes or the entry expires (then the flow falls back to
// short-TTL allow). First-received bytes win on overlap (r50),
// so a later Initial cannot repaint an already-seen SNI.

pub const QUIC_PROBE_MAX_FLOWS: usize = 512;
pub const QUIC_PROBE_MAX_BYTES: u64 = 16384;
pub const QUIC_PROBE_TTL_SECS: u64 = 10;

struct QuicProbeEntry {
    segs: CryptoSegs,
    exp: u64,
    first: u64,
}

#[derive(Default)]
pub struct QuicProbeBuffer {
    m: HashMap<String, QuicProbeEntry>,
}

impl QuicProbeBuffer {
    pub fn new() -> Self {
        QuicProbeBuffer {
            m: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.m.len()
    }
    pub fn is_empty(&self) -> bool {
        self.m.is_empty()
    }

    /// Merge `segs` into the flow's buffer; returns the assembled
    /// contiguous ClientHello prefix.
    pub fn add(&mut self, key: &str, segs: &CryptoSegs, now: u64) -> Vec<u8> {
        let expired = self.m.get(key).map(|e| now > e.exp).unwrap_or(false);
        if !self.m.contains_key(key) || expired {
            if self.m.len() >= QUIC_PROBE_MAX_FLOWS {
                self.evict(now);
            }
            self.m.insert(
                key.to_string(),
                QuicProbeEntry {
                    segs: CryptoSegs::new(),
                    exp: now + QUIC_PROBE_TTL_SECS,
                    first: now,
                },
            );
        }
        let e = self.m.get_mut(key).unwrap();
        // r50: first-received bytes win on overlap
        // (merge_crypto_segs).
        let filtered: CryptoSegs = segs
            .iter()
            .filter(|(off, seg)| {
                **off <= QUIC_PROBE_MAX_BYTES && seg.len() as u64 <= QUIC_PROBE_MAX_BYTES
            })
            .map(|(off, seg)| (*off, seg.clone()))
            .collect();
        merge_crypto_segs(&mut e.segs, &filtered);
        assemble_crypto(&e.segs, crypto_max_end(&e.segs))
    }

    pub fn has(&self, key: &str, now: u64) -> bool {
        self.m.get(key).map(|e| now < e.exp).unwrap_or(false)
    }

    pub fn drop_flow(&mut self, key: &str) {
        self.m.remove(key);
    }

    pub fn clear(&mut self) {
        self.m.clear();
    }

    pub fn sweep(&mut self, now: u64) {
        self.m.retain(|_, v| now <= v.exp);
    }

    fn evict(&mut self, now: u64) {
        self.m.retain(|_, v| now <= v.exp);
        if let Some(oldest) = self
            .m
            .iter()
            .min_by(|a, b| a.1.first.cmp(&b.1.first).then(a.0.cmp(b.0)))
            .map(|(k, _)| k.clone())
        {
            self.m.remove(&oldest);
        }
    }
}

// ---------- TCP SNI/HTTP probe buffer ----------
//
// A ClientHello / HTTP request split across TCP segments:
// bytes are appended only when they continue the expected
// sequence number (appending retransmits blindly corrupted the
// stream — the length field then read garbage and the hello
// either never parsed or parsed to the wrong hostname).
// 512 flows x 8KB (fix54r33: PQ/ECH hellos exceed the old 2KB
// cap), 30s TTL from first sight (not refreshed on append).

pub const PROBE_MAX_FLOWS: usize = 512;
pub const PROBE_TTL_SECS: u64 = 30;
// Byte cap is crate::fresh::PROBE_MAX_BYTES (8192).

struct ProbeEntry {
    seq: u32, // next expected sequence number
    data: Vec<u8>,
    exp: u64,
    first: u64,
}

#[derive(Default)]
pub struct TcpProbeBuffer {
    m: HashMap<String, ProbeEntry>,
}

impl TcpProbeBuffer {
    pub fn new() -> Self {
        TcpProbeBuffer {
            m: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.m.len()
    }
    pub fn is_empty(&self) -> bool {
        self.m.is_empty()
    }

    /// Returns (bytes usable for parsing, give_up). give_up
    /// means a gap (missing bytes that will never arrive) or an
    /// expired entry — in every case the caller passes the
    /// packet and marks the flow allowed. A gap is never
    /// "waited out": the client has already sent past it. Note
    /// the entry survives a gap give-up (Go semantics); it is
    /// only dropped on expiry/eviction/`drop_flow`.
    /// `reasm=false` is the legacy arrival-order mode (capped,
    /// sequence ignored).
    pub fn append_flow(
        &mut self,
        key: &str,
        seq: u32,
        payload0: &[u8],
        reasm: bool,
        now: u64,
    ) -> (Vec<u8>, bool) {
        if !self.m.contains_key(key) {
            if self.m.len() >= PROBE_MAX_FLOWS {
                self.evict(now);
            }
            self.m.insert(
                key.to_string(),
                ProbeEntry {
                    seq,
                    data: Vec::new(),
                    exp: now + PROBE_TTL_SECS,
                    first: now,
                },
            );
        } else if now > self.m[key].exp {
            self.m.remove(key);
            return (Vec::new(), true);
        }
        let e = self.m.get_mut(key).unwrap();
        if !reasm {
            // Legacy mode: first-packet / arrival-order only, capped.
            let room = crate::fresh::PROBE_MAX_BYTES.saturating_sub(e.data.len());
            if room > 0 {
                let take = payload0.len().min(room);
                e.data.extend_from_slice(&payload0[..take]);
            }
            return (e.data.clone(), false);
        }
        // Sequence-aware path. Offsets are compared as signed
        // 32-bit differences so a rollover in the middle of a
        // hello still works.
        let diff = seq.wrapping_sub(e.seq) as i32;
        match diff.cmp(&0) {
            std::cmp::Ordering::Equal => {
                append_capped(e, payload0);
            }
            std::cmp::Ordering::Greater => {
                // Gap: bytes [e.seq, seq) are missing and this
                // segment starts past them, so no part of it
                // continues the buffered stream. Appending a
                // suffix would silently close the hole and
                // corrupt the stream. Give up.
                return (Vec::new(), true);
            }
            std::cmp::Ordering::Less => {
                let back = (-(diff as i64)) as usize;
                if back >= payload0.len() {
                    // Entirely old (pure retransmit): ignore,
                    // keep waiting.
                    return (e.data.clone(), false);
                }
                // Overlaps the tail we already have: append
                // only the new bytes.
                append_capped(e, &payload0[back..]);
            }
        }
        (e.data.clone(), false)
    }

    fn evict(&mut self, now: u64) {
        self.m.retain(|_, v| now <= v.exp);
        // Still full: drop the oldest entry (by first-seen).
        if let Some(oldest) = self
            .m
            .iter()
            .min_by(|a, b| a.1.first.cmp(&b.1.first).then(a.0.cmp(b.0)))
            .map(|(k, _)| k.clone())
        {
            self.m.remove(&oldest);
        }
    }

    /// Drop every buffered partial hello (fix54r37: a filter
    /// switch change must not let a hello buffered under the old
    /// switches be judged under the new ones).
    pub fn clear(&mut self) {
        self.m.clear();
    }

    /// A pending partial hello/request for `key` (r50: a cached
    /// flow with a probe in flight must keep feeding the probe
    /// instead of serving the cached verdict to the completing
    /// segment).
    pub fn has(&self, key: &str, now: u64) -> bool {
        self.m.get(key).map(|e| now < e.exp).unwrap_or(false)
    }

    pub fn drop_flow(&mut self, key: &str) {
        self.m.remove(key);
    }

    pub fn sweep(&mut self, now: u64) {
        self.m.retain(|_, v| now <= v.exp);
    }
}

fn append_capped(e: &mut ProbeEntry, payload: &[u8]) {
    let room = crate::fresh::PROBE_MAX_BYTES.saturating_sub(e.data.len());
    if room == 0 {
        return;
    }
    let take = payload.len().min(room);
    e.data.extend_from_slice(&payload[..take]);
    e.seq = e.seq.wrapping_add(take as u32);
}
