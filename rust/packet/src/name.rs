//! Hostname candidates and normalisation shared by the DNS / TLS /
//! HTTP / QUIC parsers. Port of the helpers in Go `parse.go`.

/// A set of distinct hostname candidates extracted from one packet:
/// the first name plus additional distinct ones (r49 parser-
/// differential guard — duplicate server_name extensions / Host
/// headers are illegal, but stacks disagree on first-vs-last, so
/// callers block when ANY candidate is blocked). `extra` is empty
/// on the normal single-name path. Total is capped at 8.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Candidates {
    pub first: String,
    pub extra: Vec<String>,
}

impl Candidates {
    pub fn new() -> Self {
        Candidates::default()
    }

    pub fn is_empty(&self) -> bool {
        self.first.is_empty()
    }

    /// All candidates, first one first.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.first.as_str())
            .filter(|s| !s.is_empty())
            .chain(self.extra.iter().map(|s| s.as_str()))
    }

    /// Fold `n` into the set, dropping duplicates and capping the
    /// count (a hello stuffed with server_name extensions must not
    /// turn judging into a list-scan amplifier). Go `addCandidate`.
    pub fn add(&mut self, n: &str) {
        if n.is_empty() || n == self.first {
            return;
        }
        if self.first.is_empty() {
            self.first = n.to_string();
            return;
        }
        if self.extra.iter().any(|e| e == n) {
            return;
        }
        if self.extra.len() >= 7 {
            return;
        }
        self.extra.push(n.to_string());
    }

    pub fn add_all(&mut self, other: &Candidates) {
        for n in other.iter() {
            self.add(n);
        }
    }
}

/// Sanity-check a name extracted from a packet before it is matched
/// against the lists or written into a stats/log file. Wire labels
/// can carry arbitrary bytes (spaces, even newlines); an unchecked
/// name could forge extra lines in the "domain count time" stats
/// files. Real hostnames (punycode included) are letters/digits/
/// hyphen plus dot and underscore separators, at most 253 chars,
/// with no empty labels. Go `validParsedName` (input is expected
/// already lowercased — uppercase is rejected).
pub fn valid_parsed_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    for &c in name.as_bytes() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-' || c == b'_' {
            continue;
        }
        return false;
    }
    !name.starts_with('.') && !name.ends_with('.') && !name.contains("..")
}

/// Classifies one QNAME byte for the r50 fast scan:
/// 0 = already-normalised [a-z0-9-_], 1 = uppercase (lowercase it),
/// 2 = dot byte inside a label (empty-label check applies),
/// 3 = '*' (only as a whole leading "*." wildcard label, r50),
/// 4 = invalid. Go `dnsLabelClass`.
pub(crate) const fn dns_label_class(c: u8) -> u8 {
    match c {
        b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => 0,
        b'A'..=b'Z' => 1,
        b'.' => 2,
        b'*' => 3,
        _ => 4,
    }
}

fn clean_validated(v: &[u8]) -> Option<String> {
    if v.is_empty() || v.len() > 253 {
        return None;
    }
    let mut buf = [0u8; 253];
    let mut prev_dot = true; // leading dot is an empty label
    for (i, &c0) in v.iter().enumerate() {
        let c = c0.to_ascii_lowercase();
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'.' || c == b'-' || c == b'_') {
            return None;
        }
        if c == b'.' && prev_dot {
            return None; // empty label
        }
        prev_dot = c == b'.';
        buf[i] = c;
    }
    if prev_dot {
        return None;
    }
    // Validated ASCII above.
    Some(String::from_utf8_lossy(&buf[..v.len()]).into_owned())
}

/// Normalise one TLS server_name entry: lowercases, strips a
/// leading "*.", a ":digits" port suffix and root trailing dots,
/// validates. Go `cleanSNIName`.
pub(crate) fn clean_sni_name(v0: &[u8]) -> Option<String> {
    let mut v = v0;
    if v.len() >= 2 && v[0] == b'*' && v[1] == b'.' {
        v = &v[2..];
    }
    // ":port" suffix (digits only, not inside a bracketed literal).
    if let Some(i) = v.iter().rposition(|&c| c == b':') {
        if i > 0 && !v.contains(&b']') {
            let suffix = &v[i + 1..];
            if !suffix.is_empty() && suffix.iter().all(|c| c.is_ascii_digit()) {
                v = &v[..i];
            }
        }
    }
    while v.last() == Some(&b'.') {
        v = &v[..v.len() - 1];
    }
    clean_validated(v)
}

/// Normalise a Host/authority value: trims space, strips :port
/// (not inside [v6]), brackets and root trailing dots, lowercases,
/// validates. Shared by the Host header and the request-target
/// fallbacks so all judge identically. Go `cleanHTTPHost`.
pub(crate) fn clean_http_host(v0: &[u8]) -> Option<String> {
    let mut v = trim_space(v0);
    if v.len() >= 2 && v[0] == b'*' && v[1] == b'.' {
        v = &v[2..]; // r50 wildcard host
    }
    // r49: userinfo-shaped Host ("x@ads.example.com") is invalid,
    // but stacks that split on '@' route by the part after it;
    // judge that part instead of declaring the host unusable.
    if let Some(at) = v.iter().rposition(|&c| c == b'@') {
        v = &v[at + 1..];
    }
    if let Some(i) = v.iter().rposition(|&c| c == b':') {
        if i > 0 && !v.contains(&b']') {
            v = &v[..i];
        }
    }
    // Go bytes.Trim(v, "[]"): any '[' / ']' at either end.
    while v.first() == Some(&b'[') || v.first() == Some(&b']') {
        v = &v[1..];
    }
    while v.last() == Some(&b'[') || v.last() == Some(&b']') {
        v = &v[..v.len() - 1];
    }
    while v.last() == Some(&b'.') {
        v = &v[..v.len() - 1]; // fix54r46 trailing dot
    }
    clean_validated(v)
}

/// Go `bytes.TrimSpace`: ASCII whitespace plus the UTF-8 encodings
/// of U+0085 (NEL) and U+00A0 (NBSP) at the edges.
pub(crate) fn trim_space(mut v: &[u8]) -> &[u8] {
    loop {
        match v.first() {
            Some(b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r') => v = &v[1..],
            Some(0xc2) if v.len() >= 2 && (v[1] == 0x85 || v[1] == 0xa0) => v = &v[2..],
            _ => break,
        }
    }
    loop {
        match v.last() {
            Some(b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r') => v = &v[..v.len() - 1],
            Some(0x85 | 0xa0) if v.len() >= 2 && v[v.len() - 2] == 0xc2 => {
                v = &v[..v.len() - 2]
            }
            _ => break,
        }
    }
    v
}

/// ASCII case-insensitive equality. Go `equalFoldBytes`.
pub(crate) fn equal_fold_bytes(b: &[u8], s: &str) -> bool {
    b.len() == s.len()
        && b.iter()
            .zip(s.bytes())
            .all(|(&c, d)| c.to_ascii_lowercase() == d.to_ascii_lowercase())
}
