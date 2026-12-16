//! HTTP Host extraction. Port of Go `parse.go`
//! (`parseHTTPHostsState` and friends).

use crate::name::{clean_http_host, equal_fold_bytes, trim_space, Candidates};

/// Tri-state result of HTTP Host parsing (r47), mirroring
/// `SniState`: a request whose headers are split across TCP
/// segments used to fail on the first packet and the flow was
/// cached allow — Host in segment two was never judged.
/// `NeedMore` buffers like a split ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpHostState {
    /// Not HTTP, or complete headers with no usable host.
    None,
    /// Looks like HTTP, headers incomplete, no Host yet (any
    /// candidates collected so far ride along).
    NeedMore,
    Found,
}

// r50: +WebDAV / extension methods an ad SDK or HTTPDNS client
// may use; an unknown method read as not-HTTP and pinned allow.
// Hot methods stay first for the linear scan.
const HTTP_METHODS: &[&str] = &[
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE",
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT",
    "SEARCH", "QUERY", "NOTIFY", "SUBSCRIBE", "POLL",
];

/// Extract the Host header (without port) from an HTTP request
/// whose headers are contained in `b`.
pub fn parse_http_host(b: &[u8]) -> Option<String> {
    let (name, st) = parse_http_host_state(b);
    if st == HttpHostState::Found {
        Some(name)
    } else {
        None
    }
}

/// Parse `b` as the start of an HTTP request.
pub fn parse_http_host_state(b: &[u8]) -> (String, HttpHostState) {
    let (cands, st) = parse_http_hosts_state(b);
    if st != HttpHostState::Found {
        return (String::new(), st);
    }
    (cands.first, st)
}

/// [`parse_http_host_state`] plus additional distinct host
/// candidates (r49 parser-differential guard). Candidates, in
/// order: the request-target authority (CONNECT authority-form /
/// absolute-form — a proxy routes by it and RFC 9112 says Host
/// must be ignored when absolute-form is present), then every
/// Host header (duplicates are illegal; stacks disagree on
/// first-vs-last). Callers block when ANY candidate is blocked.
/// Judging waits for the header block to complete (usually the
/// same packet) so a duplicate Host in the next segment cannot
/// hide; the 8KB cap still forces a decision on what was
/// collected.
///
/// r50 differentials: TAB as request-line separator, whitespace
/// before the Host colon ("Host : x"), obs-fold continuation of
/// a Host header, longer absolute-form schemes
/// ("websocket://..."), and pipelined requests in the same
/// buffer (a second request behind an allowed first one;
/// Content-Length bodies are skipped, chunked bodies are not
/// scanned). Pipelined requests must carry an HTTP/ version
/// token, so an upload body that merely starts with "GET " is
/// not judged as a request. At most 4 requests are scanned.
pub fn parse_http_hosts_state(b0: &[u8]) -> (Candidates, HttpHostState) {
    const MAX_HEAD: usize = 8192;
    let truncated = b0.len() > MAX_HEAD;
    let mut b = if truncated { &b0[..MAX_HEAD] } else { b0 };
    let mut cands = Candidates::new();
    for req in 0..4 {
        // Request line: METHOD SP/HT target [SP/HT HTTP/x.y]
        let mut sp: Option<usize> = None;
        for i in 0..b.len().min(32) {
            if b[i] == b' ' || b[i] == b'\t' {
                sp = Some(i);
                break;
            }
            if b[i] == b'\n' {
                break;
            }
        }
        let sp = match sp {
            Some(s) if s > 0 => s,
            _ => {
                if req == 0 && !truncated && looks_http_prefix(b) {
                    return (Candidates::new(), HttpHostState::NeedMore);
                }
                break;
            }
        };
        let method = &b[..sp];
        let known = match method {
            b"GET" | b"POST" | b"HEAD" | b"PUT" | b"DELETE" | b"OPTIONS" | b"PATCH"
            | b"CONNECT" | b"TRACE" => true,
            _ => HTTP_METHODS.iter().any(|m| equal_fold_bytes(method, m)),
        };
        if !known {
            break;
        }
        let mut rest = &b[sp..];
        while !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
            rest = &rest[1..];
        }
        let line_end = rest.iter().position(|&c| c == b'\n');
        let mut sep: Option<usize> = None;
        for i in 0..rest.len() {
            if rest[i] == b' ' || rest[i] == b'\t' || rest[i] == b'\n' {
                if rest[i] != b'\n' {
                    sep = Some(i);
                }
                break;
            }
        }
        let target: &[u8] = match (sep, line_end) {
            (Some(sep), le) if le.is_none() || sep < le.unwrap() => {
                if req > 0 {
                    // Pipelined: require the version token.
                    let mut ver = &rest[sep..];
                    while !ver.is_empty() && (ver[0] == b' ' || ver[0] == b'\t') {
                        ver = &ver[1..];
                    }
                    if let Some(nl) = ver.iter().position(|&c| c == b'\n') {
                        ver = &ver[..nl];
                    }
                    if ver.last() == Some(&b'\r') {
                        ver = &ver[..ver.len() - 1];
                    }
                    if !ver.starts_with(b"HTTP/") {
                        let st = http_state_of(&cands);
                        return (cands, st);
                    }
                }
                &rest[..sep]
            }
            (_, Some(le)) if req == 0 => {
                // r49: HTTP/0.9-style request line (no version).
                let t = &rest[..le];
                if t.last() == Some(&b'\r') {
                    &t[..t.len() - 1]
                } else {
                    t
                }
            }
            _ => {
                if req == 0 && !truncated {
                    return (Candidates::new(), HttpHostState::NeedMore); // target still arriving
                }
                let st = http_state_of(&cands);
                return (cands, st);
            }
        };
        let line_end = match line_end {
            Some(le) => le,
            None => {
                if req == 0 && !truncated {
                    return (Candidates::new(), HttpHostState::NeedMore);
                }
                let st = http_state_of(&cands);
                return (cands, st);
            }
        };
        // Request-target candidate first.
        if equal_fold_bytes(method, "CONNECT") {
            if let Some(host) = clean_http_host(target) {
                cands.add(&host);
            }
        } else if !target.is_empty() && target[0] != b'/' {
            // Absolute-form only; origin-form ("/path") skips the scan.
            if let Some(i) = find_subslice(target, b"://") {
                if i > 0 && i <= 16 && valid_scheme(&target[..i]) {
                    let mut authority = &target[i + 3..];
                    if let Some(j) = authority
                        .iter()
                        .position(|&c| c == b'/' || c == b'?' || c == b'#')
                    {
                        authority = &authority[..j];
                    }
                    if let Some(at) = authority.iter().rposition(|&c| c == b'@') {
                        authority = &authority[at + 1..];
                    }
                    if let Some(host) = clean_http_host(authority) {
                        cands.add(&host);
                    }
                }
            }
        }
        // Header lines until the empty line; collect every Host.
        let mut head = &rest[line_end + 1..];
        let mut complete = false;
        let mut prev_host = false;
        let mut content_len: i64 = -1;
        let mut chunked = false;
        while !head.is_empty() {
            let nl = head.iter().position(|&c| c == b'\n');
            let (mut line, next_head) = match nl {
                None => (head, &head[head.len()..]),
                Some(nl) => (&head[..nl], &head[nl + 1..]),
            };
            head = next_head;
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            if line.is_empty() {
                complete = true;
                break;
            }
            if line[0] == b' ' || line[0] == b'\t' {
                // r50 obs-fold: a continuation of the Host header
                // carries the value some stacks route by
                // ("Host:\r\n ads.example.com").
                if prev_host {
                    if let Some(host) = clean_http_host(line) {
                        cands.add(&host);
                    }
                }
            } else if let Some(v) = host_header_value(line) {
                prev_host = true;
                if let Some(host) = clean_http_host(v) {
                    cands.add(&host);
                }
                // An unusable Host value no longer ends judging:
                // another candidate may still be the routed name.
            } else {
                prev_host = false;
                if line[0] == b'c' || line[0] == b'C' {
                    if let Some(v) = header_value(line, "content-length") {
                        content_len = atoi_bytes(v);
                    }
                } else if line[0] == b't' || line[0] == b'T' {
                    if let Some(v) = header_value(line, "transfer-encoding") {
                        if contains_fold(v, b"chunked") {
                            chunked = true;
                        }
                    }
                }
            }
            if nl.is_none() {
                break; // partial last line, headers may continue
            }
        }
        if !complete {
            if req == 0 && !truncated {
                // Candidates collected so far ride along: the
                // caller waits for more segments normally, but
                // at its buffer cap it judges what was collected
                // instead of pinning allow.
                return (cands, HttpHostState::NeedMore);
            }
            let st = http_state_of(&cands);
            return (cands, st);
        }
        // Pipelined next request in the same buffer (r50).
        if chunked || head.is_empty() {
            break;
        }
        if content_len > 0 {
            if content_len as usize >= head.len() {
                break; // body fills the rest; next request is a later segment
            }
            head = &head[content_len as usize..];
        }
        b = head;
    }
    let st = http_state_of(&cands);
    (cands, st)
}

fn http_state_of(cands: &Candidates) -> HttpHostState {
    if cands.first.is_empty() {
        HttpHostState::None
    } else {
        HttpHostState::Found
    }
}

/// RFC 3986 scheme check.
fn valid_scheme(s: &[u8]) -> bool {
    if s.is_empty() || !s[0].is_ascii_alphabetic() {
        return false;
    }
    s[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.')
}

/// Value of a Host header line, allowing whitespace before the
/// colon (r50: "Host : x" is rejected by the RFC but accepted by
/// some origin stacks).
fn host_header_value(line: &[u8]) -> Option<&[u8]> {
    if line.len() < 5 || (line[0] != b'H' && line[0] != b'h') || !equal_fold_bytes(&line[..4], "host")
    {
        return None;
    }
    let mut rest = &line[4..];
    while !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
        rest = &rest[1..];
    }
    if rest.is_empty() || rest[0] != b':' {
        return None;
    }
    Some(&rest[1..])
}

/// Value of header `name` (lowercase) in `line`, trimmed.
fn header_value<'a>(line: &'a [u8], name: &str) -> Option<&'a [u8]> {
    if line.len() <= name.len() || !equal_fold_bytes(&line[..name.len()], name) {
        return None;
    }
    let mut rest = &line[name.len()..];
    while !rest.is_empty() && (rest[0] == b' ' || rest[0] == b'\t') {
        rest = &rest[1..];
    }
    if rest.is_empty() || rest[0] != b':' {
        return None;
    }
    Some(trim_space(&rest[1..]))
}

fn atoi_bytes(v: &[u8]) -> i64 {
    if v.is_empty() {
        return -1;
    }
    let mut n: i64 = 0;
    for &c in v {
        if !c.is_ascii_digit() {
            return -1;
        }
        n = n * 10 + (c - b'0') as i64;
        if n > 1 << 30 {
            return -1;
        }
    }
    n
}

/// Whether `b` could still grow into an HTTP request line (a
/// method prefix, or method + partial target with no second
/// space yet). Anything else is definitively not HTTP.
/// r49: case-insensitive, matching `parse_http_hosts_state`.
pub fn looks_http_prefix(b: &[u8]) -> bool {
    if b.is_empty() || b.len() > 8192 {
        return false;
    }
    for m in HTTP_METHODS {
        if b.len() <= m.len() && equal_fold_bytes(b, &m[..b.len()]) {
            return true;
        }
        if b.len() > m.len()
            && (b[m.len()] == b' ' || b[m.len()] == b'\t')
            && equal_fold_bytes(&b[..m.len()], m)
        {
            return true;
        }
    }
    false
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

fn contains_fold(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if haystack.len() < needle_lower.len() {
        return false;
    }
    haystack.windows(needle_lower.len()).any(|w| {
        w.iter()
            .zip(needle_lower.iter())
            .all(|(&c, &d)| c.to_ascii_lowercase() == d)
    })
}
