//! app-label / app-labels-batch, port of Go applabel.go.
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const RES_STRING_POOL: u16 = 0x0001;
const RES_TABLE: u16 = 0x0002;
const RES_XML: u16 = 0x0003;
const RES_XML_START_ELEM: u16 = 0x0102;
const RES_TABLE_PACKAGE: u16 = 0x0200;
const RES_TABLE_TYPE: u16 = 0x0201;
const TYPED_STRING: u8 = 0x03;
const TYPED_REFERENCE: u8 = 0x01;
const TYPED_ATTRIBUTE: u8 = 0x02;
const NO_INDEX: u32 = 0xffffffff;

#[derive(Clone, Copy)]
struct Chunk {
    typ: u16,
    header_size: u16,
    size: u32,
    off: usize,
}

fn u16at(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_chunk(b: &[u8], off: usize) -> Option<Chunk> {
    let c = Chunk {
        typ: u16at(b, off)?,
        header_size: u16at(b, off + 2)?,
        size: u32at(b, off + 4)?,
        off,
    };
    if c.header_size < 8 || (c.size as usize) < c.header_size as usize || off + c.size as usize > b.len() {
        return None;
    }
    Some(c)
}

fn pool_string(b: &[u8], off: usize, utf8: bool, limit: usize) -> String {
    if off >= limit || off >= b.len() {
        return String::new();
    }
    if utf8 {
        let mut p = off;
        for n in 0..2 {
            if p >= b.len() {
                return String::new();
            }
            let v = b[p];
            p += 1;
            if v & 0x80 != 0 {
                if p >= b.len() {
                    return String::new();
                }
                if n == 1 {
                    let l = ((v & 0x7f) as usize) << 8 | b[p] as usize;
                    p += 1;
                    if p + l > b.len() || p + l > limit {
                        return String::new();
                    }
                    return String::from_utf8_lossy(&b[p..p + l]).to_string();
                }
                p += 1;
            } else if n == 1 {
                let l = v as usize;
                if p + l > b.len() || p + l > limit {
                    return String::new();
                }
                return String::from_utf8_lossy(&b[p..p + l]).to_string();
            }
        }
        return String::new();
    }
    let Some(l) = u16at(b, off) else { return String::new() };
    let mut p = off + 2;
    let mut n = l as usize;
    if l & 0x8000 != 0 {
        let Some(l2) = u16at(b, p) else { return String::new() };
        n = ((l & 0x7fff) as usize) << 16 | l2 as usize;
        p += 2;
    }
    if n > 1 << 16 || p + n * 2 > b.len() || p + n * 2 > limit {
        return String::new();
    }
    let u: Vec<u16> = (0..n).filter_map(|i| u16at(b, p + i * 2)).collect();
    String::from_utf16_lossy(&u)
}

fn string_pool(b: &[u8], c: Chunk) -> Vec<String> {
    if c.typ != RES_STRING_POOL || c.header_size < 28 {
        return Vec::new();
    }
    let (Some(count), Some(flags), Some(strings_start)) =
        (u32at(b, c.off + 8), u32at(b, c.off + 16), u32at(b, c.off + 20))
    else {
        return Vec::new();
    };
    if count > 1 << 20 {
        return Vec::new();
    }
    let utf8 = flags & 0x100 != 0;
    let base = c.off + strings_start as usize;
    (0..count)
        .map(|i| match u32at(b, c.off + c.header_size as usize + i as usize * 4) {
            Some(rel) => pool_string(b, base + rel as usize, utf8, c.off + c.size as usize),
            None => String::new(),
        })
        .collect()
}

fn start_elem_label(b: &[u8], c: Chunk, pool: &[String]) -> Option<(String, u32)> {
    if c.header_size < 16 || (c.size as usize) < 36 {
        return None;
    }
    let name_idx = u32at(b, c.off + 20)? as usize;
    if pool.get(name_idx).map(|s| s.as_str()) != Some("application") {
        return None;
    }
    let attr_start = u16at(b, c.off + 24)? as usize;
    let attr_size = u16at(b, c.off + 26)? as usize;
    let attr_count = u16at(b, c.off + 28)? as usize;
    if attr_size < 20 {
        return None;
    }
    let base = c.off + 16 + attr_start;
    for i in 0..attr_count {
        let a = base + i * attr_size;
        if a + 20 > c.off + c.size as usize || a + 20 > b.len() {
            break;
        }
        let an_idx = u32at(b, a + 4).unwrap_or(NO_INDEX) as usize;
        if pool.get(an_idx).map(|s| s.as_str()) != Some("label") {
            continue;
        }
        let raw = u32at(b, a + 8).unwrap_or(NO_INDEX);
        if raw != NO_INDEX {
            if let Some(s) = pool.get(raw as usize) {
                if !s.is_empty() {
                    return Some((s.clone(), 0));
                }
            }
        }
        let data_type = b[a + 15];
        let data = u32at(b, a + 16).unwrap_or(0);
        match data_type {
            TYPED_STRING => {
                if let Some(s) = pool.get(data as usize) {
                    return Some((s.clone(), 0));
                }
            }
            TYPED_REFERENCE | TYPED_ATTRIBUTE => return Some((String::new(), data)),
            _ => {}
        }
        return Some((String::new(), 0));
    }
    None
}

fn manifest_label(axml: &[u8]) -> (String, u32) {
    let Some(top) = read_chunk(axml, 0) else { return (String::new(), 0) };
    if top.typ != RES_XML {
        return (String::new(), 0);
    }
    let mut pool: Vec<String> = Vec::new();
    let mut have_pool = false;
    let mut off = top.header_size as usize;
    while off + 8 <= top.size as usize {
        let Some(c) = read_chunk(axml, off) else { break };
        match c.typ {
            RES_STRING_POOL => {
                if !have_pool {
                    pool = string_pool(axml, c);
                    have_pool = true;
                }
            }
            RES_XML_START_ELEM => {
                if let Some(r) = start_elem_label(axml, c, &pool) {
                    return r;
                }
            }
            _ => {}
        }
        off += c.size as usize;
    }
    (String::new(), 0)
}

fn type_entry(
    b: &[u8],
    c: Chunk,
    want_type: u32,
    want_entry: u32,
    global: &[String],
) -> Option<(String, u32, i32)> {
    if (c.size as usize) < 20 || c.off + 20 > b.len() {
        return None;
    }
    let id = b[c.off + 8] as u32;
    let flags = b[c.off + 9];
    if id != want_type {
        return None;
    }
    let entry_count = u32at(b, c.off + 12)?;
    let entries_start = u32at(b, c.off + 16)?;
    let mut score = 10;
    if c.off + 32 <= b.len() {
        let lang = &b[c.off + 28..c.off + 30];
        let country = &b[c.off + 30..c.off + 32];
        score = if lang == b"zh" && (country == b"CN" || country == b"SG") {
            100
        } else if lang == b"zh" {
            90
        } else if lang == [0, 0] {
            50
        } else if lang == b"en" {
            40
        } else {
            10
        };
    }
    let offsets_base = c.off + c.header_size as usize;
    let entry_off: u32;
    if flags & 0x01 != 0 {
        let mut found = None;
        for i in 0..entry_count {
            let idx = u16at(b, offsets_base + i as usize * 4)?;
            let off4 = u16at(b, offsets_base + i as usize * 4 + 2)?;
            if idx as u32 == want_entry {
                found = Some(off4 as u32 * 4);
                break;
            }
        }
        entry_off = found?;
    } else if flags & 0x02 != 0 {
        if want_entry >= entry_count {
            return None;
        }
        let v = u16at(b, offsets_base + want_entry as usize * 2)?;
        if v == 0xffff {
            return None;
        }
        entry_off = v as u32 * 4;
    } else {
        if want_entry >= entry_count {
            return None;
        }
        let v = u32at(b, offsets_base + want_entry as usize * 4)?;
        if v == NO_INDEX {
            return None;
        }
        entry_off = v;
    }
    let e = c.off + entries_start as usize + entry_off as usize;
    let e_size = u16at(b, e)? as usize;
    let e_flags = u16at(b, e + 2)?;
    if e_flags & 0x0001 != 0 {
        return None;
    }
    let v = e + e_size;
    if v + 8 > b.len() || v + 8 > c.off + c.size as usize {
        return None;
    }
    let data_type = b[v + 3];
    let data = u32at(b, v + 4).unwrap_or(0);
    match data_type {
        TYPED_STRING => match global.get(data as usize) {
            Some(s) if !s.is_empty() => Some((s.clone(), 0, score)),
            _ => None,
        },
        TYPED_REFERENCE | TYPED_ATTRIBUTE => Some((String::new(), data, score)),
        _ => None,
    }
}

fn arsc_label(arsc: &[u8], res_id: u32, depth: i32) -> String {
    if depth > 4 || res_id == 0 {
        return String::new();
    }
    let Some(top) = read_chunk(arsc, 0) else { return String::new() };
    if top.typ != RES_TABLE {
        return String::new();
    }
    let mut global: Vec<String> = Vec::new();
    let mut have_global = false;
    let mut best: Option<(i32, String, u32)> = None;
    let want_pkg = res_id >> 24;
    let want_type = (res_id >> 16) & 0xff;
    let want_entry = res_id & 0xffff;
    let mut off = top.header_size as usize;
    while off + 8 <= top.size as usize {
        let Some(c) = read_chunk(arsc, off) else { break };
        match c.typ {
            RES_STRING_POOL => {
                if !have_global {
                    global = string_pool(arsc, c);
                    have_global = true;
                }
            }
            RES_TABLE_PACKAGE => {
                let pkg_id = u32at(arsc, c.off + 8).unwrap_or(0);
                if pkg_id == want_pkg || want_pkg == 0x7f {
                    let mut so = c.off + c.header_size as usize;
                    while so + 8 <= c.off + c.size as usize {
                        let Some(sc) = read_chunk(arsc, so) else { break };
                        if sc.typ == RES_TABLE_TYPE {
                            if let Some((v, r, score)) =
                                type_entry(arsc, sc, want_type, want_entry, &global)
                            {
                                if best.as_ref().map(|b| score > b.0).unwrap_or(true) {
                                    best = Some((score, v, r));
                                }
                            }
                        }
                        so += sc.size as usize;
                    }
                }
            }
            _ => {}
        }
        off += c.size as usize;
    }
    match best {
        None => String::new(),
        Some((_, val, _)) if !val.is_empty() => val,
        Some((_, _, r)) if r != 0 && r != res_id => arsc_label(arsc, r, depth + 1),
        _ => String::new(),
    }
}

fn apk_in_dir(dir: &Path) -> PathBuf {
    let base = dir.join("base.apk");
    if base.is_file() {
        return base;
    }
    let Ok(ents) = std::fs::read_dir(dir) else { return PathBuf::new() };
    let mut apks: Vec<String> = ents
        .flatten()
        .filter(|e| !e.path().is_dir() && e.file_name().to_string_lossy().ends_with(".apk"))
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    apks.sort();
    for n in &apks {
        if !n.starts_with("split_") {
            return dir.join(n);
        }
    }
    apks.first().map(|n| dir.join(n)).unwrap_or_default()
}

fn resolve_apk_path(path: &str) -> PathBuf {
    if path.is_empty() {
        return PathBuf::new();
    }
    let p = Path::new(path);
    match std::fs::metadata(p) {
        Ok(m) => {
            if m.is_dir() {
                apk_in_dir(p)
            } else {
                p.to_path_buf()
            }
        }
        Err(_) => {
            if p.file_name().map(|n| n == "base.apk").unwrap_or(false) {
                apk_in_dir(p.parent().unwrap_or(Path::new(".")))
            } else {
                PathBuf::new()
            }
        }
    }
}

/// Minimal zip reader: central directory, stored + deflate entries.
#[allow(dead_code)]
fn zip_read_entries(data: &[u8], want: &[&str]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    if data.len() < 22 {
        return out;
    }
    // find EOCD
    let mut eocd = None;
    let start = data.len().saturating_sub(22 + 65536);
    for i in (start..=data.len() - 22).rev() {
        if data[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(i);
            break;
        }
    }
    let Some(eocd) = eocd else { return out };
    let cd_size = u32at(data, eocd + 12).unwrap_or(0) as usize;
    let cd_off = u32at(data, eocd + 16).unwrap_or(0) as usize;
    let mut off = cd_off;
    let cd_end = (cd_off + cd_size).min(data.len());
    while off + 46 <= cd_end {
        if data[off..off + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let method = u16at(data, off + 10).unwrap_or(0);
        let comp_size = u32at(data, off + 20).unwrap_or(0) as usize;
        let uncomp_size = u32at(data, off + 24).unwrap_or(0) as usize;
        let name_len = u16at(data, off + 28).unwrap_or(0) as usize;
        let extra_len = u16at(data, off + 30).unwrap_or(0) as usize;
        let comment_len = u16at(data, off + 32).unwrap_or(0) as usize;
        let local_off = u32at(data, off + 42).unwrap_or(0) as usize;
        let name = String::from_utf8_lossy(
            data.get(off + 46..off + 46 + name_len).unwrap_or(&[]),
        )
        .to_string();
        off += 46 + name_len + extra_len + comment_len;
        if !want.contains(&name.as_str()) || uncomp_size > 64 << 20 {
            continue;
        }
        // local header
        if local_off + 30 > data.len() || data[local_off..local_off + 4] != [0x50, 0x4b, 0x03, 0x04] {
            continue;
        }
        let lname = u16at(data, local_off + 26).unwrap_or(0) as usize;
        let lextra = u16at(data, local_off + 28).unwrap_or(0) as usize;
        let data_off = local_off + 30 + lname + lextra;
        let Some(comp) = data.get(data_off..data_off + comp_size) else { continue };
        let content = match method {
            0 => comp.to_vec(),
            8 => match miniz_oxide::inflate::decompress_to_vec_with_limit(comp, 64 << 20) {
                Ok(v) => v,
                Err(_) => continue,
            },
            _ => continue,
        };
        out.push((name, content));
    }
    out
}

pub fn clean_label(s: &str) -> String {
    let s = s.trim();
    let s: String = s
        .chars()
        .map(|c| if matches!(c, '\t' | '\n' | '\r' | '|') { ' ' } else { c })
        .collect();
    if s.starts_with('@') {
        return String::new();
    }
    s.chars().take(40).collect()
}

fn plain_xml_label(s: &str) -> String {
    let Some(i) = s.find("<application") else { return String::new() };
    let seg = &s[i..];
    let seg = match seg.find('>') {
        Some(j) => &seg[..j],
        None => seg,
    };
    for key in ["android:label=\"", "label=\""] {
        if let Some(k) = seg.find(key) {
            let rest = &seg[k + key.len()..];
            if let Some(e) = rest.find('"') {
                if e > 0 {
                    return clean_label(&rest[..e]);
                }
            }
        }
    }
    String::new()
}

/// r121: 只读 zip 尾部目录 + 目标条目，不整包读入。旧版整包
/// read，几百个应用（含几百 MB 大包）8 并行全量读 IO/内存，
/// warm 超时被杀、名字缓存大面积空，面板只剩包名。
fn zip_read_entries_file(path: &Path, want: &[&str]) -> Vec<(String, Vec<u8>)> {
    use std::io::{Read as _, Seek, SeekFrom};
    let Ok(mut f) = std::fs::File::open(path) else { return Vec::new() };
    let Ok(len) = f.metadata().map(|m| m.len()) else { return Vec::new() };
    if len < 22 {
        return Vec::new();
    }
    let tail_len = len.min(22 + 65536);
    let mut tail = vec![0u8; tail_len as usize];
    if f.seek(SeekFrom::Start(len - tail_len)).is_err() || f.read_exact(&mut tail).is_err() {
        return Vec::new();
    }
    let mut eocd = None;
    for i in (0..=tail.len() - 22).rev() {
        if tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(i);
            break;
        }
    }
    let Some(eocd) = eocd else { return Vec::new() };
    let cd_size = u32at(&tail, eocd + 12).unwrap_or(0) as u64;
    let cd_off = u32at(&tail, eocd + 16).unwrap_or(0) as u64;
    if cd_off + cd_size > len || cd_size > 64 << 20 {
        return Vec::new();
    }
    let mut cd = vec![0u8; cd_size as usize];
    if f.seek(SeekFrom::Start(cd_off)).is_err() || f.read_exact(&mut cd).is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 46 <= cd.len() {
        if cd[off..off + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let method = u16at(&cd, off + 10).unwrap_or(0);
        let comp_size = u32at(&cd, off + 20).unwrap_or(0) as usize;
        let uncomp_size = u32at(&cd, off + 24).unwrap_or(0) as usize;
        let name_len = u16at(&cd, off + 28).unwrap_or(0) as usize;
        let extra_len = u16at(&cd, off + 30).unwrap_or(0) as usize;
        let comment_len = u16at(&cd, off + 32).unwrap_or(0) as usize;
        let local_off = u32at(&cd, off + 42).unwrap_or(0) as u64;
        let name = String::from_utf8_lossy(cd.get(off + 46..off + 46 + name_len).unwrap_or(&[])).to_string();
        off += 46 + name_len + extra_len + comment_len;
        if !want.contains(&name.as_str()) || uncomp_size > 64 << 20 || comp_size > 64 << 20 {
            continue;
        }
        let mut lh = [0u8; 30];
        if f.seek(SeekFrom::Start(local_off)).is_err() || f.read_exact(&mut lh).is_err() {
            continue;
        }
        if lh[0..4] != [0x50, 0x4b, 0x03, 0x04] {
            continue;
        }
        let lname = u16at(&lh, 26).unwrap_or(0) as u64;
        let lextra = u16at(&lh, 28).unwrap_or(0) as u64;
        let mut comp = vec![0u8; comp_size];
        if f.seek(SeekFrom::Start(local_off + 30 + lname + lextra)).is_err()
            || f.read_exact(&mut comp).is_err()
        {
            continue;
        }
        let content = match method {
            0 => comp,
            8 => match miniz_oxide::inflate::decompress_to_vec_with_limit(&comp, 64 << 20) {
                Ok(v) => v,
                Err(_) => continue,
            },
            _ => continue,
        };
        out.push((name, content));
    }
    out
}

pub fn apk_label(path: &str) -> String {
    let path = resolve_apk_path(path);
    if path.as_os_str().is_empty() {
        return String::new();
    }
    let entries = zip_read_entries_file(&path, &["AndroidManifest.xml", "resources.arsc"]);
    let mut manifest: Option<Vec<u8>> = None;
    let mut arsc: Option<Vec<u8>> = None;
    for (name, content) in entries {
        if name == "AndroidManifest.xml" {
            manifest = Some(content);
        } else {
            arsc = Some(content);
        }
    }
    let Some(manifest) = manifest else { return String::new() };
    let trimmed: Vec<u8> = manifest
        .iter()
        .skip_while(|c| c.is_ascii_whitespace())
        .copied()
        .collect();
    if trimmed.first() == Some(&b'<') {
        return plain_xml_label(&String::from_utf8_lossy(&manifest));
    }
    let (label, res_id) = manifest_label(&manifest);
    if !label.is_empty() {
        return clean_label(&label);
    }
    if res_id != 0 {
        if let Some(arsc) = arsc {
            return clean_label(&arsc_label(&arsc, res_id, 0));
        }
    }
    String::new()
}

pub fn app_label_cmd(args: &[String]) -> i32 {
    if args.is_empty() {
        println!();
        return 1;
    }
    let label = apk_label(&args[0]);
    println!("{label}");
    if label.is_empty() { 1 } else { 0 }
}

pub fn app_labels_batch_cmd() -> i32 {
    let epoch = crate::sys::now_unix();
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    let jobs: Vec<(String, String)> = input
        .lines()
        .filter(|l| l.len() <= 1024 * 1024)
        .filter_map(|l| {
            let (pkg, apk) = l.split_once('\t')?;
            if pkg.is_empty() || apk.is_empty() {
                None
            } else {
                Some((pkg.to_string(), apk.to_string()))
            }
        })
        .collect();
    let (tx, rx) = std::sync::mpsc::channel::<(String, String, String)>();
    let jobs = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(jobs)));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let tx = tx.clone();
        let jobs = jobs.clone();
        handles.push(std::thread::spawn(move || loop {
            let job = jobs.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
            match job {
                Some((pkg, apk)) => {
                    let label = apk_label(&apk);
                    if tx.send((pkg, apk, label)).is_err() {
                        break;
                    }
                }
                None => break,
            }
        }));
    }
    drop(tx);
    let stdout = std::io::stdout();
    let mut w = std::io::BufWriter::new(stdout.lock());
    for (pkg, apk, label) in rx {
        let _ = writeln!(w, "{pkg}\t{apk}\t{epoch}\t{label}");
    }
    let _ = w.flush();
    for h in handles {
        let _ = h.join();
    }
    0
}

/// r121: 应用名全量预热改 Rust（旧 shell warm + 整包读 APK
/// 超时被杀，缓存大面积空）。读 packages.xml 增量解析，
/// 合并进 app_labels.tsv（新空不冲旧好名），原子落盘。
pub fn app_labels_warm_cmd() -> i32 {
    let data = std::env::var("NORA_DATA_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/data/adb/modules/nora_adblock/data"));
    let _ = std::fs::create_dir_all(&data);
    let lock = data.join("run/.app_labels.lockdir");
    if std::fs::create_dir(&lock).is_err() {
        let stale = std::fs::metadata(&lock)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs() >= 600)
            .unwrap_or(false);
        if !stale {
            return 0;
        }
        let _ = std::fs::remove_dir(&lock);
        if std::fs::create_dir(&lock).is_err() {
            return 0;
        }
    }
    let rc = app_labels_warm_inner(&data);
    let _ = std::fs::remove_dir(&lock);
    rc
}

fn attr_of(line: &str, key: &str) -> String {
    let pat = format!("{key}=\"");
    let Some(i) = line.find(&pat) else { return String::new() };
    let rest = &line[i + pat.len()..];
    match rest.find('"') {
        Some(e) => rest[..e].to_string(),
        None => String::new(),
    }
}

fn app_labels_warm_inner(data: &Path) -> i32 {
    let px = std::env::var("NORA_PACKAGES_XML")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/data/system/packages.xml".into());
    let xml = std::fs::read(&px).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let mut apk_of: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for line in xml.lines() {
        if !line.contains("<package ") {
            continue;
        }
        let name = attr_of(line, "name");
        let mut path = attr_of(line, "codePath");
        if name.is_empty() || path.is_empty() {
            continue;
        }
        if !path.ends_with(".apk") {
            path.push_str("/base.apk");
        }
        apk_of.insert(name, path);
    }
    if apk_of.is_empty() {
        // r146: packages.xml ABX 二进制文本解析为空，回退 cmd 枚举路径
        for args in [
            vec!["cmd", "package", "list", "packages", "-f"],
            vec!["pm", "list", "packages", "-f"],
        ] {
            if let Ok(out) = std::process::Command::new(args[0]).args(&args[1..]).output() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let Some(rest) = line.strip_prefix("package:") else { continue };
                    let Some(i) = rest.rfind('=') else { continue };
                    let (path, pkg) = (&rest[..i], rest[i + 1..].trim());
                    if !pkg.is_empty() && !pkg.contains('=') && !path.is_empty() {
                        apk_of.insert(pkg.to_string(), path.to_string());
                    }
                }
            }
            if !apk_of.is_empty() {
                break;
            }
        }
    }
    if apk_of.is_empty() {
        return 0;
    }
    let cache_path = data.join("run/app_labels.tsv");
    let mut cache: std::collections::HashMap<String, (String, i64, String)> =
        std::collections::HashMap::new();
    if let Ok(text) = std::fs::read_to_string(&cache_path) {
        for line in text.lines() {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() >= 3 {
                cache.insert(
                    f[0].to_string(),
                    (f[1].to_string(), f[2].parse().unwrap_or(0), f.get(3).unwrap_or(&"").to_string()),
                );
            }
        }
    }
    let now = crate::sys::now_unix();
    let todo: Vec<(String, String)> = apk_of
        .iter()
        .filter(|(pkg, apk)| match cache.get(*pkg) {
            None => true,
            Some((capk, epoch, lab)) => {
                capk != *apk || (lab.is_empty() && now - epoch >= 600) || (!lab.is_empty() && now - epoch >= 604800)
            }
        })
        .map(|(p, a)| (p.clone(), a.clone()))
        .collect();
    if todo.is_empty() {
        return 0;
    }
    let jobs = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(todo)));
    let (tx, rx) = std::sync::mpsc::channel::<(String, String, String)>();
    let mut handles = Vec::new();
    for _ in 0..8 {
        let tx = tx.clone();
        let jobs = jobs.clone();
        handles.push(std::thread::spawn(move || loop {
            let job = jobs.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
            match job {
                Some((pkg, apk)) => {
                    let label = apk_label(&apk);
                    if tx.send((pkg, apk, label)).is_err() {
                        break;
                    }
                }
                None => break,
            }
        }));
    }
    drop(tx);
    let mut done = 0usize;
    for (pkg, apk, label) in rx {
        done += 1;
        let keep_old = label.is_empty()
            && cache.get(&pkg).map(|t| !t.2.is_empty()).unwrap_or(false);
        if !keep_old {
            cache.insert(pkg, (apk, now, label));
        }
        // 分批落盘：中途被杀也不全丢
        if done % 50 == 0 {
            write_labels_cache(&cache_path, &cache);
        }
    }
    for h in handles {
        let _ = h.join();
    }
    write_labels_cache(&cache_path, &cache);
    0
}

fn write_labels_cache(
    path: &Path,
    cache: &std::collections::HashMap<String, (String, i64, String)>,
) {
    let mut rows: Vec<String> = cache
        .iter()
        .map(|(p, (a, e, l))| format!("{p}\t{a}\t{e}\t{l}"))
        .collect();
    rows.sort();
    let body = rows.join("\n") + "\n";
    let _ = crate::util::write_file_atomic(path, body.as_bytes());
}
