//! 自研归档（全 Rust，不再依赖外部 tar/gzip/sha256sum）：
//! - ustar tar 写：目录递归、普通文件、符号链接（只存链接本身、
//!   不跟随，口径同旧 `tar -C dir .`）、`./` 前缀、长名 prefix 切分。
//! - tar 读/列：校验 header checksum，支持 ustar prefix、GNU 长名
//!   （`L`/`K`）与 pax `path`/`linkpath`（`x`/`g`），条目数与总
//!   大小上限。链接/设备等非普通条目原样列出，由调用方按类型拒绝
//!   （config-import 的错误文案口径不变）。
//! - tar 解：只解普通文件与目录，拒绝链接/设备/绝对路径/`..`/
//!   重复文件，剥 setuid/setgid/sticky 位，父目录不跟随符号链接。
//! - gzip 写/读：头/CRC32/ISIZE 自研，deflate/inflate 用已有依赖
//!   miniz_oxide（with-alloc 下压缩 API 可用，实测 compress_to_vec
//!   输出原始 deflate）。读侧解析 FEXTRA/FNAME/FCOMMENT/FHCRC，
//!   校验 CRC 与 ISIZE；单成员（系统 tar -czf 即单成员）。
//! - sha256：自研增量实现（与 cloud.rs 私有实现同算法，cloud.rs
//!   不动），文件版分块读不整文件进内存。

use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// 列/解默认上限：config 导入包压缩后 ≤2MiB、7 个文件各 ≤256KiB，
/// 解压后 tar 给 32MiB 足够宽裕，同时挡住 zip 炸弹填盘/爆内存。
pub const MAX_ENTRIES: usize = 128;
pub const MAX_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PAX_BYTES: u64 = 1024 * 1024;
const WRITE_MAX_ENTRIES: usize = 100_000;
const WRITE_MAX_DEPTH: usize = 64;

// ---------- sha256（增量） ----------

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

impl Sha256 {
    fn new() -> Sha256 {
        Sha256 {
            h: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total: 0,
        }
    }
    fn block(&mut self, chunk: &[u8]) {
        debug_assert_eq!(chunk.len(), 64);
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) = (
            self.h[0], self.h[1], self.h[2], self.h[3], self.h[4], self.h[5], self.h[6], self.h[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA_K[i])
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
        for (dst, v) in self.h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *dst = dst.wrapping_add(v);
        }
    }
    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.block(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            self.block(&data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }
    fn hex(mut self) -> String {
        let bitlen = self.total.wrapping_mul(8);
        // 填充不计入 total：直接走 buf/block，不经 update 的计数。
        let mut pad = vec![0x80u8];
        while (self.buf_len + pad.len()) % 64 != 56 {
            pad.push(0);
        }
        pad.extend_from_slice(&bitlen.to_be_bytes());
        for &b in &pad {
            self.buf[self.buf_len] = b;
            self.buf_len += 1;
            if self.buf_len == 64 {
                let block = self.buf;
                self.block(&block);
                self.buf_len = 0;
            }
        }
        self.h.iter().map(|x| format!("{x:08x}")).collect()
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut s = Sha256::new();
    s.update(data);
    s.hex()
}

/// 文件 sha256（分块读）；打不开/读失败返回 None（调用方按旧
/// sha256sum 失败口径输出空串）。
pub fn sha256_file_hex(p: &Path) -> Option<String> {
    let mut f = std::fs::File::open(p).ok()?;
    let mut s = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => s.update(&buf[..n]),
            Err(_) => return None,
        }
    }
    Some(s.hex())
}

// ---------- CRC32（gzip 用，IEEE 多项式自研表） ----------

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
const CRC_TABLE: [u32; 256] = crc_table();

pub fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xffff_ffffu32;
    for &b in data {
        c = CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    c ^ 0xffff_ffff
}

// ---------- gzip ----------

/// 标准 gzip 单成员：10 字节头（无名、无 mtime）+ 原始 deflate
/// （miniz_oxide 压缩）+ CRC32/ISIZE 尾。系统 tar -tzf / gzip -d 可解。
pub fn gzip_compress(data: &[u8]) -> Vec<u8> {
    let deflated = miniz_oxide::deflate::compress_to_vec(data, 6);
    let mut out = Vec::with_capacity(deflated.len() + 18);
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// 解析 gzip 头（FEXTRA/FNAME/FCOMMENT/FHCRC），inflate 后校验
/// CRC32 与 ISIZE。`max_out` 为解压上限（防炸弹）。
pub fn gzip_decompress(data: &[u8], max_out: usize) -> Result<Vec<u8>, String> {
    if data.len() < 18 {
        return Err("gzip: too short".into());
    }
    if data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return Err("gzip: bad magic/method".into());
    }
    let flags = data[3];
    if flags & 0xe0 != 0 {
        return Err("gzip: reserved flag bits set".into());
    }
    let mut pos = 10usize;
    let need = |pos: usize, n: usize| -> Result<(), String> {
        if pos.checked_add(n).map(|e| e <= data.len()).unwrap_or(false) {
            Ok(())
        } else {
            Err("gzip: truncated header".into())
        }
    };
    if flags & 0x04 != 0 {
        // FEXTRA
        need(pos, 2)?;
        let xlen = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        need(pos, xlen)?;
        pos += xlen;
    }
    for bit in [0x08u8, 0x10] {
        // FNAME / FCOMMENT：NUL 结尾
        if flags & bit != 0 {
            let end = data[pos..]
                .iter()
                .position(|&b| b == 0)
                .ok_or("gzip: unterminated name/comment")?;
            pos += end + 1;
        }
    }
    if flags & 0x02 != 0 {
        // FHCRC：头 CRC32 低 16 位
        need(pos, 2)?;
        let want = u16::from_le_bytes([data[pos], data[pos + 1]]);
        if crc32(&data[..pos]) as u16 != want {
            return Err("gzip: header crc mismatch".into());
        }
        pos += 2;
    }
    if data.len() < pos + 8 {
        return Err("gzip: truncated".into());
    }
    let (payload, trailer) = data[pos..].split_at(data.len() - pos - 8);
    let want_crc = u32::from_le_bytes(trailer[0..4].try_into().unwrap());
    let want_isize = u32::from_le_bytes(trailer[4..8].try_into().unwrap());
    let out = miniz_oxide::inflate::decompress_to_vec_with_limit(payload, max_out)
        .map_err(|e| format!("gzip: inflate failed: {:?}", e.status))?;
    if out.len() as u32 != want_isize {
        return Err("gzip: isize mismatch".into());
    }
    if crc32(&out) != want_crc {
        return Err("gzip: crc mismatch".into());
    }
    Ok(out)
}

// ---------- tar 条目 ----------

#[derive(Debug, Clone)]
pub struct TarEntry {
    pub name: String,
    /// ustar typeflag：b'0'/0 普通文件，b'5' 目录，b'2' 符号链接，
    /// b'1' 硬链接，b'3'/b'4' 设备，b'6' fifo，其余原样保留。
    pub typeflag: u8,
    pub mode: u32,
    pub size: u64,
    pub linkname: String,
    pub data: Vec<u8>,
}

impl TarEntry {
    pub fn is_regular(&self) -> bool {
        self.typeflag == b'0' || self.typeflag == 0
    }
    pub fn is_dir(&self) -> bool {
        self.typeflag == b'5'
    }
}

// ---------- tar 写 ----------

fn put_octal(field: &mut [u8], value: u64) {
    // 字段宽 n：n-1 位八进制 + NUL（size/mtime 亦可空格结尾，
    // 统一 NUL 结尾，GNU/BusyBox/toybox tar 均接受）。
    let digits = field.len() - 1;
    let s = format!("{value:0digits$o}");
    field[..digits].copy_from_slice(&s.as_bytes()[s.len() - digits..]);
    field[digits] = 0;
}

/// 写一个 ustar header（512 字节）。长名按 prefix 切分：
/// prefix ≤155、name 段 ≤100，切不出则报错拒绝（不截断）。
fn tar_header(
    name: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    mtime: i64,
    typeflag: u8,
    linkname: &[u8],
) -> Result<[u8; 512], String> {
    if size > 0o77_7777_7777 {
        return Err(format!("tar: file too large for ustar: {size}"));
    }
    if linkname.len() > 100 {
        return Err("tar: linkname too long".into());
    }
    let (prefix, short): (&[u8], &[u8]) = if name.len() <= 100 {
        (&[], name)
    } else {
        let mut split = None;
        for i in 0..name.len() {
            if name[i] == b'/' && i > 0 && i <= 155 {
                let rest = name.len() - i - 1;
                if rest > 0 && rest <= 100 {
                    split = Some(i);
                    break;
                }
            }
        }
        match split {
            Some(i) => (&name[..i], &name[i + 1..]),
            None => {
                return Err(format!(
                    "tar: name too long for ustar: {}",
                    String::from_utf8_lossy(name)
                ))
            }
        }
    };
    let mut h = [0u8; 512];
    h[..short.len()].copy_from_slice(short);
    put_octal(&mut h[100..108], (mode & 0o7777) as u64);
    put_octal(&mut h[108..116], uid.min(0o777_7777) as u64);
    put_octal(&mut h[116..124], gid.min(0o777_7777) as u64);
    put_octal(&mut h[124..136], size);
    put_octal(&mut h[136..148], mtime.clamp(0, 0o77_7777_7777) as u64);
    h[156] = typeflag;
    h[157..157 + linkname.len()].copy_from_slice(linkname);
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    put_octal(&mut h[329..337], 0); // devmajor
    put_octal(&mut h[337..345], 0); // devminor
    h[345..345 + prefix.len()].copy_from_slice(prefix);
    // checksum：chksum 字段先按空格计
    for b in &mut h[148..156] {
        *b = b' ';
    }
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    let s = format!("{sum:06o}");
    h[148..154].copy_from_slice(s.as_bytes());
    h[154] = 0;
    h[155] = b' ';
    Ok(h)
}

fn walk_write(
    fs_path: &Path,
    arc_name: &[u8],
    is_root: bool,
    depth: usize,
    count: &mut usize,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if depth > WRITE_MAX_DEPTH {
        return Err(format!("tar: directory too deep: {}", fs_path.display()));
    }
    *count += 1;
    if *count > WRITE_MAX_ENTRIES {
        return Err("tar: too many entries".into());
    }
    // 根目录跟随（同 tar -C），其余不跟随：符号链接只存链接本身。
    let md = if is_root {
        std::fs::metadata(fs_path)
    } else {
        std::fs::symlink_metadata(fs_path)
    }
    .map_err(|e| format!("tar: stat {}: {e}", fs_path.display()))?;
    let ft = md.file_type();
    let mode = md.permissions().mode();
    if ft.is_dir() {
        let mut name = arc_name.to_vec();
        if !name.ends_with(b"/") {
            name.push(b'/');
        }
        out.extend_from_slice(&tar_header(
            &name,
            mode,
            md.uid(),
            md.gid(),
            0,
            md.mtime(),
            b'5',
            &[],
        )?);
        let mut children: Vec<_> = std::fs::read_dir(fs_path)
            .map_err(|e| format!("tar: read_dir {}: {e}", fs_path.display()))?
            .collect::<Result<_, _>>()
            .map_err(|e| format!("tar: read_dir {}: {e}", fs_path.display()))?;
        children.sort_by_key(|e| e.file_name().as_bytes().to_vec());
        for child in children {
            let mut child_arc = arc_name.to_vec();
            if !child_arc.ends_with(b"/") {
                child_arc.push(b'/');
            }
            child_arc.extend_from_slice(child.file_name().as_bytes());
            walk_write(&child.path(), &child_arc, false, depth + 1, count, out)?;
        }
        Ok(())
    } else if ft.is_file() {
        let data =
            std::fs::read(fs_path).map_err(|e| format!("tar: read {}: {e}", fs_path.display()))?;
        out.extend_from_slice(&tar_header(
            arc_name,
            mode,
            md.uid(),
            md.gid(),
            data.len() as u64,
            md.mtime(),
            b'0',
            &[],
        )?);
        out.extend_from_slice(&data);
        let pad = (512 - data.len() % 512) % 512;
        out.resize(out.len() + pad, 0);
        Ok(())
    } else if ft.is_symlink() {
        let target = std::fs::read_link(fs_path)
            .map_err(|e| format!("tar: readlink {}: {e}", fs_path.display()))?;
        out.extend_from_slice(&tar_header(
            arc_name,
            mode,
            md.uid(),
            md.gid(),
            0,
            md.mtime(),
            b'2',
            target.as_os_str().as_bytes(),
        )?);
        Ok(())
    } else {
        Err(format!(
            "tar: unsupported special file: {}",
            fs_path.display()
        ))
    }
}

/// 把目录打成 tar 字节流，条目名 `./`、`./file`、`./sub/file`
/// （与旧 `tar -C dir .` 一致）。整包进内存：诊断包文件均有
/// tail 上限，量级 MB 级，可接受。
pub fn build_tar(dir: &Path) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut count = 0usize;
    walk_write(dir, b"./", true, 0, &mut count, &mut out)?;
    out.resize(out.len() + 1024, 0); // 两块零结束
    let pad = (10240 - out.len() % 10240) % 10240; // GNU tar 默认块因子
    out.resize(out.len() + pad, 0);
    Ok(out)
}

/// 写 .tar.gz（gzip=true）或 .tar 到目标路径。失败时删掉半成品，
/// 不留一个看似存在的坏包（旧外部 tar 会留半成品，此处更严）。
pub fn create_tar_file(tar_path: &Path, dir: &Path, gzip: bool) -> Result<(), String> {
    let tar = build_tar(dir)?;
    let bytes = if gzip { gzip_compress(&tar) } else { tar };
    let write = (|| -> Result<(), String> {
        let mut f = std::fs::File::create(tar_path)
            .map_err(|e| format!("tar: create {}: {e}", tar_path.display()))?;
        f.write_all(&bytes)
            .map_err(|e| format!("tar: write {}: {e}", tar_path.display()))?;
        // fsync 尽力而为：/sdcard FUSE 上失败不该让打包失败
        // （旧外部 tar 也不 fsync）。
        let _ = f.sync_all();
        Ok(())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(tar_path);
    }
    write
}

// ---------- tar 读 ----------

fn field_bytes(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

/// 八进制字段（空格/NUL 结尾）；首字节高位置位为 GNU base-256。
fn parse_number(field: &[u8]) -> Result<u64, String> {
    if field.is_empty() {
        return Ok(0);
    }
    if field[0] & 0x80 != 0 {
        if field[0] & 0x40 != 0 {
            return Err("tar: negative base-256 number".into());
        }
        let mut v: u64 = (field[0] & 0x3f) as u64;
        for &b in &field[1..] {
            v = v
                .checked_mul(256)
                .and_then(|v| v.checked_add(b as u64))
                .ok_or("tar: number overflow")?;
        }
        return Ok(v);
    }
    let mut v: u64 = 0;
    let mut seen = false;
    for &b in field {
        match b {
            b'0'..=b'7' => {
                seen = true;
                v = v
                    .checked_mul(8)
                    .and_then(|v| v.checked_add((b - b'0') as u64))
                    .ok_or("tar: number overflow")?;
            }
            b' ' | 0 => {
                if seen {
                    break;
                }
            }
            _ => return Err("tar: bad octal field".into()),
        }
    }
    Ok(v)
}

fn header_checksum_ok(h: &[u8]) -> bool {
    let Ok(want) = parse_number(&h[148..156]) else {
        return false;
    };
    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (i, &b) in h.iter().enumerate() {
        let b = if (148..156).contains(&i) { b' ' } else { b };
        unsigned += b as u64;
        signed += b as i8 as i64;
    }
    want == unsigned || (signed >= 0 && want == signed as u64)
}

/// pax 扩展头数据：`"%d key=value\n"` 记录串，取 path/linkpath。
fn pax_path_link(data: &[u8]) -> (Option<String>, Option<String>) {
    let (mut path, mut link) = (None, None);
    let mut rest = data;
    while !rest.is_empty() {
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len) = std::str::from_utf8(&rest[..sp])
            .unwrap_or("")
            .parse::<usize>()
        else {
            break;
        };
        if len <= sp + 1 || len > rest.len() {
            break;
        }
        let record = &rest[sp + 1..len];
        let record = record.strip_suffix(b"\n").unwrap_or(record);
        if let Some(eq) = record.iter().position(|&b| b == b'=') {
            let (k, v) = (&record[..eq], &record[eq + 1..]);
            match k {
                b"path" => path = Some(String::from_utf8_lossy(v).into_owned()),
                b"linkpath" => link = Some(String::from_utf8_lossy(v).into_owned()),
                _ => {}
            }
        }
        rest = &rest[len..];
    }
    (path, link)
}

/// 解析 tar 字节流（校验 checksum/截断/上限）。链接、设备等
/// 非普通条目照常列出（typeflag 原样），拒绝与否由调用方决定；
/// GNU 长名与 pax 头不单独成条目，作用到下一条目。
pub fn parse_tar(data: &[u8], max_entries: usize, max_total: u64) -> Result<Vec<TarEntry>, String> {
    if data.len() < 512 || data.len() % 512 != 0 {
        return Err("tar: bad length".into());
    }
    let mut entries = Vec::new();
    let mut headers = 0usize;
    let mut total: u64 = 0;
    let mut pending_name: Option<String> = None;
    let mut pending_link: Option<String> = None;
    let mut off = 0usize;
    while off + 512 <= data.len() {
        let h = &data[off..off + 512];
        if h.iter().all(|&b| b == 0) {
            // 结束块之后只能是零填充
            if data[off..].iter().any(|&b| b != 0) {
                return Err("tar: nonzero data after end blocks".into());
            }
            break;
        }
        if !header_checksum_ok(h) {
            return Err("tar: header checksum mismatch".into());
        }
        headers += 1;
        if headers > max_entries {
            return Err("tar: too many entries".into());
        }
        let magic = &h[257..263];
        let ustar = magic.starts_with(b"ustar");
        if !ustar && !magic.iter().all(|&b| b == 0) {
            return Err("tar: bad magic".into());
        }
        let size = parse_number(&h[124..136])?;
        let mode = parse_number(&h[100..108])? as u32;
        let typeflag = h[156];
        let data_start = off + 512;
        let padded = size
            .checked_add(511)
            .map(|s| s / 512 * 512)
            .ok_or("tar: size overflow")?;
        let data_end = (data_start as u64)
            .checked_add(size)
            .ok_or("tar: size overflow")?;
        if data_end > data.len() as u64
            || (data_start as u64).checked_add(padded).unwrap_or(u64::MAX) > data.len() as u64
        {
            return Err("tar: truncated entry data".into());
        }
        let body = &data[data_start..data_end as usize];
        off = data_start + padded as usize;

        match typeflag {
            b'L' | b'K' => {
                // GNU 长名/长链接名
                if size > MAX_PAX_BYTES {
                    return Err("tar: longname too large".into());
                }
                let name = String::from_utf8_lossy(field_bytes(body)).into_owned();
                if typeflag == b'L' {
                    pending_name = Some(name);
                } else {
                    pending_link = Some(name);
                }
                continue;
            }
            b'x' | b'g' => {
                // pax 扩展头：x 作用于下一条目，g 全局（忽略）
                if size > MAX_PAX_BYTES {
                    return Err("tar: pax header too large".into());
                }
                if typeflag == b'x' {
                    let (p, l) = pax_path_link(body);
                    if p.is_some() {
                        pending_name = p;
                    }
                    if l.is_some() {
                        pending_link = l;
                    }
                }
                continue;
            }
            _ => {}
        }
        total = total.checked_add(size).ok_or("tar: size overflow")?;
        if total > max_total {
            return Err("tar: total size over limit".into());
        }
        let name = match pending_name.take() {
            Some(n) => n,
            None => {
                let short = String::from_utf8_lossy(field_bytes(&h[0..100])).into_owned();
                let prefix = if ustar {
                    String::from_utf8_lossy(field_bytes(&h[345..500])).into_owned()
                } else {
                    String::new()
                };
                if prefix.is_empty() {
                    short
                } else {
                    format!("{prefix}/{short}")
                }
            }
        };
        let linkname = pending_link
            .take()
            .unwrap_or_else(|| String::from_utf8_lossy(field_bytes(&h[157..257])).into_owned());
        entries.push(TarEntry {
            name,
            typeflag,
            mode,
            size,
            linkname,
            data: body.to_vec(),
        });
    }
    if pending_name.is_some() || pending_link.is_some() {
        return Err("tar: dangling longname/pax header".into());
    }
    Ok(entries)
}

/// 列 .tar.gz 条目（gzip 解压 + tar 解析，均带上限）。
pub fn list_tar_gz(data: &[u8]) -> Result<Vec<TarEntry>, String> {
    // 解压上限 = 总数据上限 + 每条 header/填充余量
    let max_out = (MAX_TOTAL_BYTES as usize)
        .saturating_add(MAX_ENTRIES * 1024)
        .saturating_add(10240);
    let tar = gzip_decompress(data, max_out)?;
    parse_tar(&tar, MAX_ENTRIES, MAX_TOTAL_BYTES)
}

// ---------- tar 解 ----------

/// 把条目解到 dest：只接受普通文件与目录；拒绝绝对路径、`..`、
/// 空路径段、链接/设备/fifo、重复文件。父目录逐级建且不跟随
/// 符号链接；已存在的普通文件先删再建（断开可能的硬链接）；
/// 权限剥 setuid/setgid/sticky。
pub fn extract_entries(entries: &[TarEntry], dest: &Path) -> Result<(), String> {
    if entries.len() > MAX_ENTRIES {
        return Err("tar: too many entries".into());
    }
    let total: u64 = entries.iter().map(|e| e.size).sum();
    if total > MAX_TOTAL_BYTES {
        return Err("tar: total size over limit".into());
    }
    std::fs::create_dir_all(dest).map_err(|e| format!("tar: create dest: {e}"))?;
    let mut seen_files: HashSet<PathBuf> = HashSet::new();
    // 目录权限延后到全部解完再设（只读目录会挡后续文件写入，
    // 口径同 GNU tar 的 delayed directory permissions）。
    let mut dir_modes: Vec<(PathBuf, u32)> = Vec::new();
    for e in entries {
        if !e.is_regular() && !e.is_dir() {
            return Err(format!("tar: non-regular entry: {}", e.name));
        }
        if e.name.starts_with('/') {
            return Err(format!("tar: absolute path entry: {}", e.name));
        }
        let mut rel = PathBuf::new();
        let parts: Vec<&str> = e.name.split('/').collect();
        for (i, part) in parts.iter().enumerate() {
            match *part {
                "" => {
                    // 仅允许目录名尾随的空段（"./"、"sub/"）
                    if i != parts.len() - 1 {
                        return Err(format!("tar: bad path entry: {}", e.name));
                    }
                }
                "." => {}
                ".." => return Err(format!("tar: parent path entry: {}", e.name)),
                p => rel.push(p),
            }
        }
        if rel.as_os_str().is_empty() {
            if e.is_dir() {
                continue; // "./" 本身
            }
            return Err(format!("tar: empty path entry: {}", e.name));
        }
        // 父目录逐级建，任一级是符号链接/非目录即拒绝
        let mut cur = dest.to_path_buf();
        let comps: Vec<_> = rel.components().collect();
        for comp in &comps[..comps.len() - 1] {
            cur.push(comp.as_os_str());
            match std::fs::symlink_metadata(&cur) {
                Ok(m) => {
                    if m.file_type().is_symlink() || !m.is_dir() {
                        return Err(format!("tar: bad parent dir: {}", cur.display()));
                    }
                }
                Err(_) => {
                    std::fs::create_dir(&cur)
                        .map_err(|err| format!("tar: mkdir {}: {err}", cur.display()))?;
                }
            }
        }
        let path = dest.join(&rel);
        if e.is_dir() {
            match std::fs::symlink_metadata(&path) {
                Ok(m) => {
                    if m.file_type().is_symlink() || !m.is_dir() {
                        return Err(format!("tar: dir entry over non-dir: {}", e.name));
                    }
                }
                Err(_) => {
                    std::fs::create_dir(&path)
                        .map_err(|err| format!("tar: mkdir {}: {err}", path.display()))?;
                }
            }
            if e.mode != 0 {
                dir_modes.push((path, e.mode & 0o777));
            }
        } else {
            if !seen_files.insert(rel.clone()) {
                return Err(format!("tar: duplicate entry: {}", e.name));
            }
            match std::fs::symlink_metadata(&path) {
                Ok(m) => {
                    if m.file_type().is_symlink() || !m.is_file() {
                        return Err(format!("tar: file entry over non-file: {}", e.name));
                    }
                    std::fs::remove_file(&path)
                        .map_err(|err| format!("tar: replace {}: {err}", path.display()))?;
                }
                Err(_) => {}
            }
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|err| format!("tar: create {}: {err}", path.display()))?;
            f.write_all(&e.data)
                .map_err(|err| format!("tar: write {}: {err}", path.display()))?;
            drop(f);
            let _ =
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(e.mode & 0o777));
        }
    }
    for (path, mode) in dir_modes.iter().rev() {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(*mode));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "nora-archive-{tag}-{}-{}",
            std::process::id(),
            crate::sys::now_unix_ms()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            &sha256_hex(&vec![b'a'; 1_000_000])[..16],
            "cdc76e5c9914fb92"
        );
        // 增量分块与整块一致（含跨 64 字节边界）
        let root = temp_dir("sha");
        let p = root.join("f.bin");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        assert_eq!(sha256_file_hex(&p).unwrap(), sha256_hex(&data));
        assert!(sha256_file_hex(&root.join("missing")).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn crc32_and_gzip_roundtrip_and_corruption() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let data = b"hello gzip ".repeat(1000);
        let gz = gzip_compress(&data);
        assert_eq!(&gz[..3], &[0x1f, 0x8b, 8]);
        assert_eq!(gzip_decompress(&gz, 1 << 20).unwrap(), data);
        // CRC 损坏拒绝
        let mut bad = gz.clone();
        let n = bad.len();
        bad[n - 8] ^= 0xff;
        assert!(gzip_decompress(&bad, 1 << 20).is_err());
        // ISIZE 损坏拒绝
        let mut bad = gz.clone();
        let n = bad.len();
        bad[n - 1] ^= 0xff;
        assert!(gzip_decompress(&bad, 1 << 20).is_err());
        // 解压上限拒绝
        assert!(gzip_decompress(&gz, 100).is_err());
        // 带 FNAME/FEXTRA/FHCRC 的头能解析
        let mut named = vec![0x1f, 0x8b, 8, 0x04 | 0x08 | 0x02, 0, 0, 0, 0, 0, 3];
        named.extend_from_slice(&4u16.to_le_bytes());
        named.extend_from_slice(b"abcd");
        named.extend_from_slice(b"file.tar\0");
        let hcrc = crc32(&named) as u16;
        named.extend_from_slice(&hcrc.to_le_bytes());
        named.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(&data, 6));
        named.extend_from_slice(&crc32(&data).to_le_bytes());
        named.extend_from_slice(&(data.len() as u32).to_le_bytes());
        assert_eq!(gzip_decompress(&named, 1 << 20).unwrap(), data);
    }

    #[test]
    fn tar_gz_write_read_extract_roundtrip() {
        let root = temp_dir("roundtrip");
        let src = root.join("src");
        std::fs::create_dir_all(src.join("sub/deep")).unwrap();
        std::fs::write(src.join("config"), "ENABLED=1\n").unwrap();
        std::fs::write(src.join("sub/deep/log.txt"), "x".repeat(5000)).unwrap();
        std::fs::write(src.join("empty"), "").unwrap();
        // 长名 >100：靠 prefix 切分
        let long_dir = src.join("a".repeat(60)).join("b".repeat(60));
        std::fs::create_dir_all(&long_dir).unwrap();
        std::fs::write(long_dir.join("f.txt"), "long").unwrap();
        std::fs::set_permissions(src.join("config"), std::fs::Permissions::from_mode(0o4755))
            .unwrap();

        let tar_gz = root.join("out.tar.gz");
        create_tar_file(&tar_gz, &src, true).unwrap();
        let entries = list_tar_gz(&std::fs::read(&tar_gz).unwrap()).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(names.contains(&"./"), "{names:?}");
        assert!(names.contains(&"./config"), "{names:?}");
        assert!(names.contains(&"./sub/deep/log.txt"), "{names:?}");
        let long_name = format!("./{}/{}/f.txt", "a".repeat(60), "b".repeat(60));
        assert!(names.contains(&long_name.as_str()), "{names:?}");
        let cfg = entries.iter().find(|e| e.name == "./config").unwrap();
        assert_eq!(cfg.data, b"ENABLED=1\n");

        let dst = root.join("dst");
        extract_entries(&entries, &dst).unwrap();
        assert_eq!(
            std::fs::read_to_string(dst.join("config")).unwrap(),
            "ENABLED=1\n"
        );
        assert_eq!(
            std::fs::read_to_string(dst.join("sub/deep/log.txt")).unwrap(),
            "x".repeat(5000)
        );
        assert_eq!(
            std::fs::read_to_string(dst.join(&long_name[2..])).unwrap(),
            "long"
        );
        // setuid 位被剥
        let mode = std::fs::metadata(dst.join("config"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7000, 0, "{mode:o}");

        // 纯 .tar 也能写/读
        let tar = root.join("out.tar");
        create_tar_file(&tar, &src, false).unwrap();
        let entries =
            parse_tar(&std::fs::read(&tar).unwrap(), MAX_ENTRIES, MAX_TOTAL_BYTES).unwrap();
        assert!(entries.iter().any(|e| e.name == "./config"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn system_tar_can_list_and_extract_our_package() {
        // 任务要求：自研包必须能被系统 tar -tzf 解开（无 tar 的
        // 环境跳过，沙箱/Android 均有）。
        let root = temp_dir("systar");
        let src = root.join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("SUMMARY.txt"), "摘要\n").unwrap();
        std::fs::write(src.join("sub/log.txt"), "y".repeat(3000)).unwrap();
        let tar_gz = root.join("nora-diag-test.tar.gz");
        create_tar_file(&tar_gz, &src, true).unwrap();
        let listing = std::process::Command::new("tar")
            .arg("-tzf")
            .arg(&tar_gz)
            .output();
        let Ok(listing) = listing else {
            let _ = std::fs::remove_dir_all(&root);
            return;
        };
        assert!(
            listing.status.success(),
            "tar -tzf failed: {}",
            String::from_utf8_lossy(&listing.stderr)
        );
        let text = String::from_utf8_lossy(&listing.stdout);
        assert!(text.contains("./SUMMARY.txt"), "{text}");
        assert!(text.contains("./sub/log.txt"), "{text}");
        let dst = root.join("dst");
        std::fs::create_dir_all(&dst).unwrap();
        let st = std::process::Command::new("tar")
            .arg("-xzf")
            .arg(&tar_gz)
            .arg("-C")
            .arg(&dst)
            .status()
            .unwrap();
        assert!(st.success());
        assert_eq!(
            std::fs::read_to_string(dst.join("SUMMARY.txt")).unwrap(),
            "摘要\n"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    fn entry(name: &str, typeflag: u8, data: &[u8]) -> TarEntry {
        TarEntry {
            name: name.into(),
            typeflag,
            mode: 0o644,
            size: data.len() as u64,
            linkname: String::new(),
            data: data.to_vec(),
        }
    }

    #[test]
    fn extract_rejects_bad_entries() {
        let root = temp_dir("bad");
        let dst = root.join("dst");
        for bad in [
            entry("../evil", b'0', b"x"),
            entry("./../evil", b'0', b"x"),
            entry("/etc/passwd", b'0', b"x"),
            entry("./config", b'2', b""), // 符号链接
            entry("./config", b'1', b""), // 硬链接
            entry("./config", b'3', b""), // 字符设备
            entry("./config", b'4', b""), // 块设备
            entry("./config", b'6', b""), // fifo
            entry("./a//b", b'0', b"x"),
            entry("./", b'0', b"x"), // 普通文件却无路径
        ] {
            assert!(
                extract_entries(std::slice::from_ref(&bad), &dst).is_err(),
                "应拒绝 {:?} type={}",
                bad.name,
                bad.typeflag as char
            );
        }
        // 重复文件拒绝
        let dup = vec![entry("./config", b'0', b"a"), entry("config", b'0', b"b")];
        assert!(extract_entries(&dup, &dst).is_err());
        assert!(!root.join("evil").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_rejects_corrupt_and_over_limit() {
        let root = temp_dir("corrupt");
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("config"), "ENABLED=1\n").unwrap();
        let tar = build_tar(&src).unwrap();
        // 改名不改 checksum -> 拒绝
        let mut bad = tar.clone();
        bad[512 + 2] ^= 0x20;
        assert!(parse_tar(&bad, MAX_ENTRIES, MAX_TOTAL_BYTES).is_err());
        // 截断 -> 拒绝
        assert!(parse_tar(&tar[..700], MAX_ENTRIES, MAX_TOTAL_BYTES).is_err());
        // 条目数/总大小上限
        assert!(parse_tar(&tar, 1, MAX_TOTAL_BYTES).is_err());
        assert!(parse_tar(&tar, MAX_ENTRIES, 4).is_err());
        // 符号链接条目：写得出（不跟随）、列得出类型、解时拒绝
        std::os::unix::fs::symlink("/etc/passwd", src.join("link")).unwrap();
        let tar = build_tar(&src).unwrap();
        let entries = parse_tar(&tar, MAX_ENTRIES, MAX_TOTAL_BYTES).unwrap();
        let link = entries.iter().find(|e| e.name == "./link").unwrap();
        assert_eq!(link.typeflag, b'2');
        assert_eq!(link.linkname, "/etc/passwd");
        assert!(extract_entries(&entries, &root.join("dst")).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_gnu_longname_and_pax_path() {
        // 手工拼 GNU 'L' + pax 'x'，验证旧外部 tar 造的包能读
        let long = format!("./{}/config", "d".repeat(120));
        let mut tar = Vec::new();
        let ldata = format!("{long}\0");
        tar.extend_from_slice(
            &tar_header(
                b"././@LongLink",
                0o644,
                0,
                0,
                ldata.len() as u64,
                0,
                b'L',
                &[],
            )
            .unwrap(),
        );
        tar.extend_from_slice(ldata.as_bytes());
        tar.resize(tar.len() + (512 - ldata.len() % 512) % 512, 0);
        tar.extend_from_slice(&tar_header(b"./truncated", 0o644, 0, 0, 3, 0, b'0', &[]).unwrap());
        tar.extend_from_slice(b"abc");
        tar.resize(tar.len() + 509, 0);
        // pax x: path=./paxname
        let rec_body = "path=./paxname\n";
        let rec = format!("{} {}", rec_body.len() + 3, rec_body);
        assert_eq!(rec.len(), rec_body.len() + 3);
        tar.extend_from_slice(
            &tar_header(b"./paxhdr", 0o644, 0, 0, rec.len() as u64, 0, b'x', &[]).unwrap(),
        );
        tar.extend_from_slice(rec.as_bytes());
        tar.resize(tar.len() + (512 - rec.len() % 512) % 512, 0);
        tar.extend_from_slice(&tar_header(b"./short", 0o644, 0, 0, 1, 0, b'0', &[]).unwrap());
        tar.extend_from_slice(b"z");
        tar.resize(tar.len() + 511, 0);
        tar.resize(tar.len() + 1024, 0);
        let entries = parse_tar(&tar, MAX_ENTRIES, MAX_TOTAL_BYTES).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, long);
        assert_eq!(entries[0].data, b"abc");
        assert_eq!(entries[1].name, "./paxname");
    }
}
