//! Minimal crypto needed by QUIC Initial decryption (RFC 9001 §5.2):
//! SHA-256, HMAC-SHA256, HKDF-Expand-Label, AES-128 (encrypt only)
//! and AES-128-GCM (decrypt only). Hand-rolled so the crate stays
//! zero-dependency; verified against FIPS 180-4 / FIPS 197 / NIST
//! GCM test vectors and OpenSSL-generated QUIC fixtures (tests).

// ---------- SHA-256 (FIPS 180-4) ----------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// r207: SHA-256 去 Vec 分配。调用方总长有界 (HMAC 内层
/// 64+info/ikm、外层 96、DCID 派生均 <200B), <=1024B 走栈
/// 缓冲零分配; 超界回退旧 Vec 路 (正确性不变, 只是慢)。
const SHA256_STACK_CAP: usize = 1024;

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let bitlen = (total as u64).wrapping_mul(8);
    // padded 长度: total + 1 (0x80) + 补零 + 8 (bitlen), 64 对齐
    let padded = (total + 72) / 64 * 64;
    if total <= SHA256_STACK_CAP {
        let mut msg = [0u8; SHA256_STACK_CAP + 72];
        let mut off = 0usize;
        for p in parts {
            msg[off..off + p.len()].copy_from_slice(p);
            off += p.len();
        }
        msg[total] = 0x80;
        // 其余补零区栈数组已清零
        msg[padded - 8..padded].copy_from_slice(&bitlen.to_be_bytes());
        return sha256_padded(&msg[..padded]);
    }
    let mut msg = Vec::with_capacity(padded);
    for p in parts {
        msg.extend_from_slice(p);
    }
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    sha256_padded(&msg)
}

/// 压缩已填充消息 (长度须为 64 倍数)。
fn sha256_padded(msg: &[u8]) -> [u8; 32] {
    debug_assert!(msg.len() % 64 == 0);
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut w = [0u32; 64];
    for block in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// HMAC-SHA256 (RFC 2104). Mirrors Go `hmacSHA256`.
pub(crate) fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        let sum = sha256(&[key]);
        k[..32].copy_from_slice(&sum);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    // r207: inner parts 栈数组, 不再 Vec 分配 (调用方 parts<=2;
    // 超 7 回退 Vec 保正确)。
    let inner = if parts.len() <= 7 {
        let mut inner_parts: [&[u8]; 8] = [&[]; 8];
        inner_parts[0] = &ipad;
        inner_parts[1..1 + parts.len()].copy_from_slice(parts);
        sha256(&inner_parts[..1 + parts.len()])
    } else {
        let mut inner_parts: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
        inner_parts.push(&ipad);
        inner_parts.extend_from_slice(parts);
        sha256(&inner_parts)
    };
    sha256(&[&opad, &inner])
}

/// HKDF-Extract (RFC 5869). Mirrors Go `hkdfExtract`.
pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, &[ikm])
}

/// TLS 1.3 HKDF-Expand-Label (RFC 8446 §7.1), output <= 32 bytes
/// (single expand block). Mirrors Go `hkdfExpandLabelArr`.
pub(crate) fn hkdf_expand_label(secret: &[u8], label: &str, length: usize) -> [u8; 32] {
    debug_assert!(length <= 32);
    let mut info = [0u8; 2 + 1 + 6 + 16 + 1];
    info[0..2].copy_from_slice(&(length as u16).to_be_bytes());
    info[2] = (6 + label.len()) as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label.as_bytes());
    let n = 9 + label.len();
    info[n] = 0; // empty context
    hmac_sha256(secret, &[&info[..n + 1], &[1u8]])
}

// ---------- AES-128 encrypt (FIPS 197) ----------

// r201: 表版密码学 (旧版每字节现算 GF 逆元, QUIC 判定 5ms+)。
// Initial 密钥由公开 DCID 派生, 查表侧信道无保密需求。
const fn gf_mul_c(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 { r ^= a; }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 { a ^= 0x1b; }
        b >>= 1;
    }
    r
}
const fn build_sbox() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        let inv = if x == 0 { 0 } else {
            let mut r = 1u8;
            let mut base = x as u8;
            let mut e = 254u16;
            while e > 0 {
                if e & 1 != 0 { r = gf_mul_c(r, base); }
                base = gf_mul_c(base, base);
                e >>= 1;
            }
            r
        };
        t[x] = inv ^ inv.rotate_left(1) ^ inv.rotate_left(2)
            ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63;
        x += 1;
    }
    t
}
const SBOX: [u8; 256] = build_sbox();
#[inline]
fn sbox(x: u8) -> u8 { SBOX[x as usize] }
#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

pub(crate) struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    pub(crate) fn new(key: &[u8; 16]) -> Self {
        const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
        let mut w = [0u8; 176];
        w[..16].copy_from_slice(key);
        for i in 4..44 {
            let mut t = [w[4 * (i - 1)], w[4 * (i - 1) + 1], w[4 * (i - 1) + 2], w[4 * (i - 1) + 3]];
            if i % 4 == 0 {
                t = [
                    sbox(t[1]) ^ RCON[i / 4 - 1],
                    sbox(t[2]),
                    sbox(t[3]),
                    sbox(t[0]),
                ];
            }
            for j in 0..4 {
                w[4 * i + j] = w[4 * (i - 4) + j] ^ t[j];
            }
        }
        let mut round_keys = [[0u8; 16]; 11];
        for (i, rk) in round_keys.iter_mut().enumerate() {
            rk.copy_from_slice(&w[16 * i..16 * i + 16]);
        }
        Aes128 { round_keys }
    }

    pub(crate) fn encrypt_block(&self, input: &[u8; 16]) -> [u8; 16] {
        // State is column-major: state[col*4+row] = input[col*4+row].
        let mut s = *input;
        let add_rk = |s: &mut [u8; 16], rk: &[u8; 16]| {
            for i in 0..16 {
                s[i] ^= rk[i];
            }
        };
        add_rk(&mut s, &self.round_keys[0]);
        for round in 1..10 {
            for b in s.iter_mut() {
                *b = sbox(*b);
            }
            // ShiftRows: row r rotates left by r.
            let t = s;
            for row in 0..4 {
                for col in 0..4 {
                    s[col * 4 + row] = t[((col + row) % 4) * 4 + row];
                }
            }
            // MixColumns (xtime 特化 x2/x3)。
            for col in 0..4 {
                let a = [s[col * 4], s[col * 4 + 1], s[col * 4 + 2], s[col * 4 + 3]];
                let x = [xtime(a[0]), xtime(a[1]), xtime(a[2]), xtime(a[3])];
                s[col * 4] = x[0] ^ (x[1] ^ a[1]) ^ a[2] ^ a[3];
                s[col * 4 + 1] = a[0] ^ x[1] ^ (x[2] ^ a[2]) ^ a[3];
                s[col * 4 + 2] = a[0] ^ a[1] ^ x[2] ^ (x[3] ^ a[3]);
                s[col * 4 + 3] = (x[0] ^ a[0]) ^ a[1] ^ a[2] ^ x[3];
            }
            add_rk(&mut s, &self.round_keys[round]);
        }
        for b in s.iter_mut() {
            *b = sbox(*b);
        }
        let t = s;
        for row in 0..4 {
            for col in 0..4 {
                s[col * 4 + row] = t[((col + row) % 4) * 4 + row];
            }
        }
        add_rk(&mut s, &self.round_keys[10]);
        s
    }
}

// ---------- AES-128-GCM decrypt (NIST SP 800-38D) ----------

/// r207: GHASH 4-bit nibble 表 (旧版每块 128 步逐位乘,
/// QUIC avg 3185us 主因之一)。GCM 表示下乘 x = 右移 1 +
/// lsb 时异或 R (SP 800-38D Algorithm 1); x 的 MSB 起第 i
/// 位对应 x^i。按 nibble 分组: X = sum_k n_k(x)*x^(4k)
/// (n_k 为第 k 个 nibble, k=0 最靠 MSB), Horner 自末
/// nibble 起 z = z*x^4 ^ (n_k(x)*H)。每 H 预计算 16 项
/// T[n] = n(x)*H 一次, 全报文所有块共用; z*x^4 用常数
/// 修正表 C4 (低 4 位的约化, GF 线性: shr4(v) =
/// (v>>4) ^ C4[v&15])。每块 32 步查表代替 128 步逐位。
const GHASH_R: u128 = 0xe1000000000000000000000000000000u128;

#[inline]
fn ghash_shr1(v: u128) -> u128 {
    // 无分支: lsb=1 时 mask 全 1 异或 R
    let mask = 0u128.wrapping_sub(v & 1);
    (v >> 1) ^ (GHASH_R & mask)
}

const fn build_ghash_c4() -> [u128; 16] {
    let mut t = [0u128; 16];
    let mut m = 0usize;
    while m < 16 {
        let mut v = m as u128;
        let mut i = 0;
        while i < 4 {
            let lsb = v & 1;
            v >>= 1;
            if lsb != 0 {
                v ^= GHASH_R;
            }
            i += 1;
        }
        t[m] = v;
        m += 1;
    }
    t
}
const GHASH_C4: [u128; 16] = build_ghash_c4();

struct GhashTable {
    t: [u128; 16],
}

impl GhashTable {
    fn new(h: &[u8; 16]) -> Self {
        let hv = u128::from_be_bytes(*h);
        // hs[j] = H*x^j, j=0..3; nibble 位 (8>>j) 对应 x^j
        let mut hs = [0u128; 4];
        hs[0] = hv;
        for j in 1..4 {
            hs[j] = ghash_shr1(hs[j - 1]);
        }
        let mut t = [0u128; 16];
        for (n, e) in t.iter_mut().enumerate() {
            let mut v = 0u128;
            for j in 0..4 {
                if n & (8 >> j) != 0 {
                    v ^= hs[j];
                }
            }
            *e = v;
        }
        GhashTable { t }
    }

    #[inline]
    fn mul(&self, x: u128) -> u128 {
        let mut z: u128 = 0;
        // k=31 (最靠 LSB 的 nibble) -> 0, Horner 见上注释
        for k in (0..32).rev() {
            let nib = ((x >> (124 - 4 * k)) & 0xf) as usize;
            z = (z >> 4) ^ GHASH_C4[(z & 0xf) as usize] ^ self.t[nib];
        }
        z
    }
}

fn ghash(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let table = GhashTable::new(h);
    let mut y: u128 = 0;
    let absorb = |data: &[u8], y: &mut u128| {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            *y = table.mul(*y ^ u128::from_be_bytes(block));
        }
    };
    absorb(aad, &mut y);
    absorb(ciphertext, &mut y);
    let len_block = ((aad.len() as u128) * 8) << 64 | (ciphertext.len() as u128) * 8;
    table.mul(y ^ len_block).to_be_bytes()
}

/// Decrypt + verify AES-128-GCM. `sealed` is ciphertext||tag(16),
/// nonce is 12 bytes (the only shape QUIC uses). None on tag
/// mismatch or a sealed blob shorter than the tag.
pub(crate) fn aes128_gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    sealed: &[u8],
    aad: &[u8],
) -> Option<Vec<u8>> {
    if sealed.len() < 16 {
        return None;
    }
    let (ciphertext, tag) = sealed.split_at(sealed.len() - 16);
    let cipher = Aes128::new(key);
    let h = cipher.encrypt_block(&[0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let s = ghash(&h, aad, ciphertext);
    let mask = cipher.encrypt_block(&j0);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= s[i] ^ mask[i] ^ tag[i];
    }
    if diff != 0 {
        return None;
    }
    // CTR mode starting at inc32(J0).
    let mut plain = Vec::with_capacity(ciphertext.len());
    let mut counter = j0;
    for chunk in ciphertext.chunks(16) {
        let c = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]])
            .wrapping_add(1);
        counter[12..16].copy_from_slice(&c.to_be_bytes());
        let keystream = cipher.encrypt_block(&counter);
        for (i, b) in chunk.iter().enumerate() {
            plain.push(b ^ keystream[i]);
        }
    }
    Some(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            hex(&sha256(&[b"abc"])),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(&[b""])),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // 56-byte message: padding spills into a second block.
        assert_eq!(
            hex(&sha256(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"])),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_stack_boundaries_and_fallback() {
        // r207: 栈路边界 (55/56 填充跨块、1024 上限) 与
        // 超界 Vec 回退路, 分片与整段结果一致。
        let mut seed = 0x12345678u32;
        let mut rnd = move || {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            (seed >> 24) as u8
        };
        for total in [0usize, 1, 55, 56, 57, 63, 64, 65, 119, 120, 1023, 1024, 1025, 2048] {
            let msg: Vec<u8> = (0..total).map(|_| rnd()).collect();
            let whole = sha256(&[&msg]);
            let mid = total / 2;
            assert_eq!(sha256(&[&msg[..mid], &msg[mid..]]), whole, "total={total}");
            assert_eq!(sha256(&[&msg[..], b"", b""]), whole, "total={total}");
        }
        // FIPS 180-4: 1,000,000 x 'a' (走超界回退路)
        assert_eq!(
            hex(&sha256(&[&vec![b'a'; 1_000_000]])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn ghash_table_equiv_bitwise() {
        // r207: 4-bit 表与 SP 800-38D Algorithm 1 逐位参考等价。
        fn mul_ref(x: u128, y: u128) -> u128 {
            let mut v = y;
            let mut z: u128 = 0;
            for i in 0..128 {
                if (x >> (127 - i)) & 1 != 0 {
                    z ^= v;
                }
                let lsb = v & 1;
                v >>= 1;
                if lsb != 0 {
                    v ^= GHASH_R;
                }
            }
            z
        }
        let mut seed = 0x9e3779b97f4a7c15u64;
        let mut rnd128 = move || {
            let mut v: u128 = 0;
            for _ in 0..2 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                v = (v << 64) | seed as u128;
            }
            v
        };
        for _ in 0..200 {
            let h = rnd128();
            let table = GhashTable::new(&h.to_be_bytes());
            for _ in 0..20 {
                let x = rnd128();
                assert_eq!(table.mul(x), mul_ref(x, h), "x={x:032x} h={h:032x}");
            }
        }
        // 退化值: H=0 / x=0 / x=MSB (x^0=1 => 结果=H)
        let h = rnd128();
        let table = GhashTable::new(&h.to_be_bytes());
        assert_eq!(table.mul(0), 0);
        assert_eq!(table.mul(1u128 << 127), h);
        assert_eq!(GhashTable::new(&[0u8; 16]).mul(rnd128()), 0);
    }

    #[test]
    fn hmac_vector() {
        // RFC 4231 test case 1.
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], &[b"Hi There"])),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn aes128_fips197() {
        let mut key = [0u8; 16];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        assert_eq!(
            hex(&Aes128::new(&key).encrypt_block(&pt)),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );
        assert_eq!(
            hex(&Aes128::new(&[0u8; 16]).encrypt_block(&[0u8; 16])),
            "66e94bd4ef8a2c3b884cfa59ca342b2e"
        );
    }

    #[test]
    fn gcm_nist_vector() {
        // NIST GCM test case 2: K=0, IV=0, P=16 zero bytes, no AAD.
        // C=0388dace60b6a392f328c2b971b2fe78, T=ab6e47d42cec13bdf53a67b21257bddf
        let sealed: Vec<u8> = (0..32)
            .map(|i| {
                let h = "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf";
                u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()
            })
            .collect();
        let plain = aes128_gcm_open(&[0u8; 16], &[0u8; 12], &sealed, &[]).unwrap();
        assert_eq!(plain, vec![0u8; 16]);
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert!(aes128_gcm_open(&[0u8; 16], &[0u8; 12], &bad, &[]).is_none());
        assert!(aes128_gcm_open(&[0u8; 16], &[0u8; 12], &sealed[..15], &[]).is_none());
    }
}
