//! Packet parsing for nora-adblockd — Rust port of the Go
//! daemon's parsers (`parse.go`, `dnsresp.go`, `quic.go`,
//! `nxdomain.go`, plus `freshParse` and the reassembly buffers
//! from `main.go`). Zero dependencies: SHA-256/HMAC/HKDF and
//! AES-128-GCM for QUIC Initial decryption are implemented in
//! `crypto` and verified against standard test vectors and
//! OpenSSL-generated fixtures.
//!
//! Scope: parsing only. Judging (blocklists, verdicts, connmark
//! pinning, IP fallback) stays in the daemon. Every parser is
//! fail-open: malformed input yields "nothing usable", never a
//! panic, and the caller ACCEPTs.
//!
//! Modules:
//! - [`ip`]: IPv4/IPv6 (+extension headers, fragmentation flags)
//!   and TCP/UDP headers -> [`PktInfo`].
//! - [`dns`]: DNS query QNAMEs (multi-question, compression
//!   pointers, wildcard labels), DNS-over-TCP framing, DNS
//!   response CNAME/DNAME/SVCB/HTTPS chain targets reachable
//!   from the QNAME, NXDOMAIN response crafting.
//! - [`tls`]: TLS ClientHello SNI candidates, tri-state
//!   (need-more / none / found / ECH), multi-record reassembly,
//!   duplicate-extension differentials.
//! - [`http`]: HTTP Host candidates (request-target authority,
//!   duplicate Host, obs-fold, pipelining), tri-state.
//! - [`quic`]: QUIC v1/v2 Initial decryption, CRYPTO segment
//!   reassembly, coalesced datagrams, 0-RTT/Initial detection.
//! - [`fresh`]: single-packet TLS-vs-HTTP classification and
//!   DoT/DoQ port rules (853/784 judged by SNI only).
//! - [`reassembly`]: per-flow TCP-DNS frame and QUIC CRYPTO
//!   probe buffers (caller-supplied clock, no locking inside).
//! - [`name`]: candidate sets and hostname normalisation.

mod crypto;
pub mod dns;
pub mod fresh;
pub mod http;
pub mod ip;
pub mod name;
pub mod quic;
pub mod reassembly;
pub mod tls;

pub use dns::{
    build_nxdomain_response, dns_question_len, ech_public_names, parse_dns_query_name,
    parse_dns_query_names,
    parse_dns_query_names_each, parse_dns_response, read_dns_name, split_tcp_frames,
    strip_tcp_frame, ChainKind, ChainTarget, DnsResponse, DNS_TYPE_A, DNS_TYPE_AAAA,
    DNS_TYPE_CNAME, DNS_TYPE_DNAME, DNS_TYPE_HTTPS, DNS_TYPE_SVCB,
};
pub use fresh::{
    fresh_candidates, fresh_incomplete_start, fresh_parse, is_dot_port, is_https_port,
    is_sni_port, parse_dot_sni, FreshKind, FreshParse, DOT_PORT, DOQ_ALT_PORT,
    PROBE_MAX_BYTES, SNI_PORTS,
};
pub use http::{
    is_h2c_preface, looks_http_prefix, parse_http_host, parse_http_host_state,
    parse_http_hosts_state, HttpHostState, H2C_PREFACE, H2C_PREFACE_MARKER,
};
pub use ip::{parse_packet, PktInfo, PROTO_TCP, PROTO_UDP};
pub use name::{valid_parsed_name, Candidates};
pub use quic::{
    assemble_crypto, client_hello_complete, crypto_max_end, merge_crypto_segs,
    parse_initial_crypto_all, parse_initial_sni, quic_datagram_kinds, quic_is_initial,
    quic_unknown_version_long_header,
    read_varint, sni_candidates_from_client_hello, sni_candidates_from_client_hello_ech,
    CryptoSegs, QuicError, QuicParse, QUIC_V2_VERSION,
};
pub use reassembly::{DnsTcpBuffer, QuicProbeBuffer, TcpProbeBuffer};
pub use tls::{
    parse_client_hello_sni, parse_client_hello_snis, parse_server_name_list,
    parse_server_name_list_all, parse_tls_server_name, parse_tls_server_name_state,
    parse_tls_server_names_state, SniState, ECH_EXTENSION_TYPE, ECH_LEGACY_EXTENSION_TYPE,
};
