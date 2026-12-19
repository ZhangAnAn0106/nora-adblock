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

/// RFC 3492 punycode 编码一个已小写的非 ASCII 标签 (不含
/// "xn--" 前缀)。零依赖手写, 与浏览器 UTS46 非过渡口径一致
/// (ß 不转 ss, 直接编码)。
fn punycode_encode_label(label: &str) -> Option<String> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;
    fn adapt(mut delta: u32, num_points: u32, first: bool) -> u32 {
        delta = if first { delta / DAMP } else { delta / 2 };
        delta += delta / num_points;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
    }
    fn digit(d: u32) -> u8 {
        if d < 26 {
            b'a' + d as u8
        } else {
            b'0' + (d - 26) as u8
        }
    }
    let chars: Vec<char> = label.chars().collect();
    let mut out: Vec<u8> = Vec::new();
    for &c in &chars {
        if c.is_ascii() {
            out.push(c as u8);
        }
    }
    let basic = out.len();
    let mut handled = basic;
    if basic > 0 && handled < chars.len() {
        out.push(b'-');
    }
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;
    while handled < chars.len() {
        let m = chars
            .iter()
            .map(|&c| c as u32)
            .filter(|&cp| cp >= n)
            .min()?;
        delta = delta.checked_add((m - n).checked_mul(handled as u32 + 1)?)?;
        n = m;
        for &c in &chars {
            let cp = c as u32;
            if cp < n {
                delta = delta.checked_add(1)?;
            } else if cp == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, handled as u32 + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
        if out.len() > 59 {
            return None; // xn-- + 编码须 <=63
        }
    }
    String::from_utf8(out).ok()
}

/// 非 ASCII 名转 punycode (r191: 原先整候选丢弃, IDN 形态的
/// 广告域在 SNI/Host/DNS/ECH public_name 里全漏判)。输入 UTF-8
/// 字节; 全角 ASCII 与 IDNA 点变体 (。．｡) 先映射; 每标签
/// ASCII 部分校验 [a-z0-9-_] 并小写, 非 ASCII 标签编码为
/// xn--。输出恒为安全 ASCII (统计文件注入面不扩大)。前导
/// "*." 保留, 尾点剥掉。空白/控制字符整名拒绝。
pub(crate) fn to_punycode_name(v: &[u8]) -> Option<String> {
    if v.is_empty() || v.len() > 768 {
        return None;
    }
    let s = std::str::from_utf8(v).ok()?;
    let mut mapped = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{3002}' | '\u{ff0e}' | '\u{ff61}' => mapped.push('.'),
            '\u{ff01}'..='\u{ff5e}' => {
                mapped.push(char::from_u32(c as u32 - 0xfee0)?);
            }
            c if c.is_whitespace() || c.is_control() => return None,
            c => mapped.push(c),
        }
    }
    let (wildcard, body) = match mapped.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, mapped.as_str()),
    };
    let body = body.trim_end_matches('.');
    if body.is_empty() || body.starts_with('.') || body.contains("..") {
        return None;
    }
    let mut out = String::new();
    if wildcard {
        out.push_str("*.");
    }
    for (i, label) in body.split('.').enumerate() {
        if label.is_empty() {
            return None;
        }
        if i > 0 {
            out.push('.');
        }
        if label.is_ascii() {
            if label.len() > 63
                || !label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
            {
                return None;
            }
            out.push_str(&label.to_ascii_lowercase());
        } else {
            // ASCII 字符混在非 ASCII 标签里也须是合法标签字符
            // (空格已在上面拒, 这里挡 '/' ':' '@' 等)。
            if !label
                .chars()
                .all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return None;
            }
            let lower: String = label.chars().flat_map(|c| c.to_lowercase()).collect();
            let enc = punycode_encode_label(&lower)?;
            if enc.len() + 4 > 63 {
                return None;
            }
            out.push_str("xn--");
            out.push_str(&enc);
        }
        if out.len() > 253 {
            return None;
        }
    }
    if out.len() > 253 || !valid_parsed_name(out.trim_start_matches("*.")) {
        return None;
    }
    Some(out)
}

fn clean_validated(v: &[u8]) -> Option<String> {
    if v.is_empty() {
        return None;
    }
    if !v.is_ascii() {
        // r191: 非 ASCII 不丢候选, 转 punycode 后照判。
        return to_punycode_name(v);
    }
    if v.len() > 253 {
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
