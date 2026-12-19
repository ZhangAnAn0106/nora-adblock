//! xtables legacy 内核直写 IP 拦截: Rust 直接走 SO_SET_REPLACE
//! 整表替换 filter 表, 不 spawn iptables/ip6tables/-restore。
//! 与 kdirect (ipset netlink) 并列的另一后端: 内核没开 ip_set 时
//! 仍可把 CIDR 分桶链一次原子灌入, 避开 vivo 临时 root 上
//! iptables-restore 逐条灌装的 xtables 锁风暴。
//!
//! 表布局约定 (本模块的全部安全前提):
//! - 自家链: 入口链 NORA_KDX4/NORA_KDX6 及其子链
//!   NORA_KDX{4,6}_<首字节hex> 与二级 _<首两字节hex>
//!   (r202, 探针链 _P 同属自家)。
//! - r193 起自家链不必在表尾: 别人的用户链 (如 netd 后建的
//!   bw_FORWARD) 挂在自家链之后时, 旧版直接报错回退分桶且
//!   永久回退 (诊断2240)。现把自家链段整体摘除、其余链段
//!   原序保留 (含计数器), 新自家后缀追加到表尾; 所有保留
//!   entry 的 standard 跳转 verdict 与 hook_entry/underflow
//!   按新偏移重映射, 跳往旧自家链的改指新入口链偏移。
//!   跳转落点不是 entry 起始、或 hook/underflow 落进自家链
//!   时仍报错回退, 不猜测。
//! - clear 只删自家链段: 保留链里还有跳转指向自家链时报错,
//!   调用方须先删 OUTPUT 跳转 (或 apply 空表留 ERROR+RETURN
//!   桩); 把跳转改成 RETURN 会改变 builtin 链语义 (不再续跑
//!   后续规则), 不静默做。
//!
//! 并发: 本进程内 Mutex 串行; r196 起读-改-写全程持现有
//! xtables.lock (只开已存在文件, 不创建/不动系统分区), 与
//! iptables/netd/Box 的 legacy 改表互斥。锁文件不可用时不硬撑,
//! 内核以 num_counters 不符回 EAGAIN 时整轮重读并退避重试
//! (最多 12 次), 挡住不走 xtables.lock 的直接改表者。
#![allow(dead_code)]

use crate::sys;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

// IPT_SO_SET_REPLACE / IPT_SO_GET_INFO = 64, IPT_SO_GET_ENTRIES = 65
// (ip6t 同号), 方向靠 getsockopt/setsockopt 区分。
const CTL_REPLACE_OR_INFO: i32 = 64;
const CTL_GET_ENTRIES: i32 = 65;
const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;
const IPPROTO_RAW: i32 = 255;
const AF_INET: i32 = 2;
const AF_INET6: i32 = 10;
const SOCK_RAW: i32 = 3;
const EAGAIN: i32 = 11;

// struct ipt_getinfo/ip6t_getinfo: name[32] valid_hooks hook_entry[5]
// underflow[5] num_entries size = 84
const GETINFO_SIZE: usize = 84;
// struct ipt_get_entries: name[32] size, entries 起始偏移按指针宽对齐
#[cfg(target_pointer_width = "64")]
const GETENTRIES_HDR: usize = 40;
#[cfg(not(target_pointer_width = "64"))]
const GETENTRIES_HDR: usize = 36;
// struct ipt_replace: name[32] valid_hooks num_entries size
// hook_entry[5] underflow[5] num_counters counters* entries[]
#[cfg(target_pointer_width = "64")]
const REPLACE_HDR: usize = 96;
#[cfg(not(target_pointer_width = "64"))]
const REPLACE_HDR: usize = 92;
const REPLACE_COUNTERS_PTR_OFF: usize = 88;

// struct xt_standard_target (含 verdict) / xt_error_target 对齐后大小
const STD_TARGET_SIZE: usize = 40;
const ERROR_TARGET_SIZE: usize = 64;
const TARGET_HDR: usize = 32; // xt_entry_target: u16 size + name[29] + u8 rev
const VERDICT_DROP: i32 = -1; // -NF_DROP-1
const VERDICT_RETURN: i32 = -5; // XT_RETURN = -NF_REPEAT-1

static OP_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy)]
struct Spec {
    fam: i32,
    af: i32,
    level: i32,
    entry_hdr: usize,      // sizeof(ipt_entry)=112 / sizeof(ip6t_entry)=168
    target_off_field: usize, // ipt_entry.target_offset @88 / ip6t @140
    dst_off: usize,        // ipt_ip.dst @4 / ip6t_ip6.dst @16
    dmsk_off: usize,       // ipt_ip.dmsk @12 / ip6t_ip6.dmsk @48
    addr_len: usize,
    max_plen: u8,
    entry_name: &'static str,
    probe_name: &'static str,
}

fn spec(fam: i32) -> Result<Spec, String> {
    match fam {
        4 => Ok(Spec {
            fam: 4, af: AF_INET, level: IPPROTO_IP,
            entry_hdr: 112, target_off_field: 88,
            dst_off: 4, dmsk_off: 12, addr_len: 4, max_plen: 32,
            entry_name: "NORA_KDX4", probe_name: "NORA_KDX4_P",
        }),
        6 => Ok(Spec {
            fam: 6, af: AF_INET6, level: IPPROTO_IPV6,
            entry_hdr: 168, target_off_field: 140,
            dst_off: 16, dmsk_off: 48, addr_len: 16, max_plen: 128,
            entry_name: "NORA_KDX6", probe_name: "NORA_KDX6_P",
        }),
        _ => Err(format!("xdirect: 不支持的 fam={fam} (只 4/6)")),
    }
}

/// 入口链名, 调用方挂 OUTPUT 跳转用。
pub fn entry_name(fam: i32) -> Result<&'static str, String> {
    Ok(spec(fam)?.entry_name)
}

fn is_own(spec: &Spec, chain: &str) -> bool {
    chain == spec.entry_name
        || chain
            .strip_prefix(spec.entry_name)
            .map(|rest| rest.starts_with('_'))
            .unwrap_or(false)
}

// ---------- 纯函数: CIDR 解析与后缀构建 ----------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Cidr {
    addr: [u8; 16], // v4 只用前 4 字节, 其余 0; 已按 plen 掩码
    plen: u8,
}

fn mask_bytes(spec: &Spec, plen: u8) -> [u8; 16] {
    let mut m = [0u8; 16];
    for i in 0..spec.addr_len {
        let bits = (plen as i32 - (i as i32) * 8).clamp(0, 8) as u32;
        m[i] = if bits == 0 { 0 } else { (0xffu16 << (8 - bits)) as u8 };
    }
    m
}

/// 解析 "addr/plen" 或裸 addr; 族不匹配/前缀超界/格式坏回 None 跳过。
fn parse_cidr(spec: &Spec, s: &str) -> Option<Cidr> {
    let (addr_s, plen) = match s.trim().split_once('/') {
        Some((a, p)) => (a, p.trim().parse::<u8>().ok()?),
        None => (s.trim(), spec.max_plen),
    };
    if plen > spec.max_plen {
        return None;
    }
    let mut addr = [0u8; 16];
    if spec.fam == 6 {
        addr.copy_from_slice(&addr_s.parse::<Ipv6Addr>().ok()?.octets());
    } else {
        addr[..4].copy_from_slice(&addr_s.parse::<Ipv4Addr>().ok()?.octets());
    }
    let m = mask_bytes(spec, plen);
    for i in 0..16 {
        addr[i] &= m[i];
    }
    Some(Cidr { addr, plen })
}

enum Target {
    Error(String),
    Verdict(i32),
}

/// 追加一条无 match 的 entry (dst 可选), target 为 ERROR 链头或
/// standard verdict (DROP/RETURN/跳链偏移)。
fn push_entry(out: &mut Vec<u8>, spec: &Spec, dst: Option<&Cidr>, target: &Target) {
    let start = out.len();
    let target_size = match target {
        Target::Error(_) => ERROR_TARGET_SIZE,
        Target::Verdict(_) => STD_TARGET_SIZE,
    };
    out.resize(start + spec.entry_hdr + target_size, 0);
    if let Some(c) = dst {
        out[start + spec.dst_off..start + spec.dst_off + spec.addr_len]
            .copy_from_slice(&c.addr[..spec.addr_len]);
        let m = mask_bytes(spec, c.plen);
        out[start + spec.dmsk_off..start + spec.dmsk_off + spec.addr_len]
            .copy_from_slice(&m[..spec.addr_len]);
    }
    let toff = start + spec.entry_hdr;
    out[start + spec.target_off_field..start + spec.target_off_field + 2]
        .copy_from_slice(&(spec.entry_hdr as u16).to_le_bytes());
    out[start + spec.target_off_field + 2..start + spec.target_off_field + 4]
        .copy_from_slice(&((spec.entry_hdr + target_size) as u16).to_le_bytes());
    out[toff..toff + 2].copy_from_slice(&(target_size as u16).to_le_bytes());
    match target {
        Target::Error(name) => {
            out[toff + 2..toff + 2 + 5].copy_from_slice(b"ERROR");
            let n = name.as_bytes();
            debug_assert!(n.len() < 30);
            out[toff + TARGET_HDR..toff + TARGET_HDR + n.len()].copy_from_slice(n);
        }
        Target::Verdict(v) => {
            // name 空串 = standard target
            out[toff + TARGET_HDR..toff + TARGET_HDR + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

/// 构建自家后缀 (r202 二级分桶): 入口链 (ERROR 头 + plen<8
/// 直 DROP + 首字节分发 + RETURN) -> 一级链 _xx (plen 8..15
/// 直 DROP + 次字节分发 + RETURN) -> 二级链 _xxyy (plen>=16
/// DROP + RETURN)。旧一级分桶每包扫入口(<=256)+桶内全表
/// (cap 8192 时桶均 ~32, 提 cap 到 32768 桶均 ~128 且热点
/// 首字节数百条); 二级后每级 <=256、叶桶均 <1, 提 cap 不
/// 拖慢每包扫描。base 为后缀起始偏移 (verdict 绝对偏移)。
/// 返回 (字节, entry 数, 实际灌入 CIDR 数); 无效/重复跳过。
fn build_suffix(spec: &Spec, base: usize, cidrs: &[String]) -> (Vec<u8>, usize, i64) {
    let uniq: BTreeSet<Cidr> = cidrs.iter().filter_map(|c| parse_cidr(spec, c)).collect();
    // r205 自研集合: 三级自适应规则树 (不靠 ip_set 内核模块,
    // 不拿别人 .ko)。plen<8 入口直 DROP; 首字节桶 plen>=16
    // >128 才下钻次字节; 次字节桶 plen>=24 >128 再下钻第三
    // 字节。cap 65536/族时每级分发 <=256、直 DROP 段有界,
    // 每包扫描不随清单线性涨; 小桶不下钻防链数膨胀毒化整表。
    type Leaf = (Vec<Cidr>, BTreeMap<u8, Vec<Cidr>>); // 直DROP, 第三字节子链
    type Mid = (Vec<Cidr>, BTreeMap<u8, Leaf>);        // 直DROP, 次字节叶链
    let mut direct: Vec<Cidr> = Vec::new();
    let mut mid: BTreeMap<u8, Mid> = BTreeMap::new();
    let mut deep: BTreeMap<u8, Vec<Cidr>> = BTreeMap::new();
    for c in &uniq {
        if c.plen < 8 {
            direct.push(*c);
        } else if c.plen < 16 {
            mid.entry(c.addr[0]).or_default().0.push(*c);
        } else {
            deep.entry(c.addr[0]).or_default().push(*c);
        }
    }
    for (b, list) in deep {
        if list.len() <= 128 {
            mid.entry(b).or_default().0.extend(list);
            continue;
        }
        let mut by1: BTreeMap<u8, Vec<Cidr>> = BTreeMap::new();
        for c in list { by1.entry(c.addr[1]).or_default().push(c); }
        for (b1, l1) in by1 {
            let n24 = l1.iter().filter(|c| c.plen >= 24).count();
            let leaf = mid.entry(b).or_default().1.entry(b1).or_default();
            if n24 > 128 {
                for c in l1 {
                    if c.plen >= 24 { leaf.1.entry(c.addr[2]).or_default().push(c); }
                    else { leaf.0.push(c); }
                }
            } else {
                leaf.0.extend(l1);
            }
        }
    }
    let std_sz = spec.entry_hdr + STD_TARGET_SIZE;
    let err_sz = spec.entry_hdr + ERROR_TARGET_SIZE;
    let entry_chain_bytes = err_sz + (direct.len() + mid.len() + 1) * std_sz;
    let mut mid_off: BTreeMap<u8, usize> = BTreeMap::new();
    let mut cur = base + entry_chain_bytes;
    for (b, (d, leaves)) in &mid {
        mid_off.insert(*b, cur);
        cur += err_sz + (d.len() + leaves.len() + 1) * std_sz;
    }
    let mut leaf_off: BTreeMap<(u8, u8), usize> = BTreeMap::new();
    for (b, (_, leaves)) in &mid {
        for (b1, (d, subs)) in leaves {
            leaf_off.insert((*b, *b1), cur);
            cur += err_sz + (d.len() + subs.len() + 1) * std_sz;
        }
    }
    let mut sub_off: BTreeMap<(u8, u8, u8), usize> = BTreeMap::new();
    for (b, (_, leaves)) in &mid {
        for (b1, (_, subs)) in leaves {
            for (b2, list) in subs {
                sub_off.insert((*b, *b1, *b2), cur);
                cur += err_sz + (list.len() + 1) * std_sz;
            }
        }
    }
    let mut out = Vec::with_capacity(cur - base);
    let mut count = 0usize;
    let push = |out: &mut Vec<u8>, dst: Option<&Cidr>, t: &Target| {
        push_entry(out, spec, dst, t);
    };
    push(&mut out, None, &Target::Error(spec.entry_name.to_string()));
    count += 1;
    for c in &direct {
        push(&mut out, Some(c), &Target::Verdict(VERDICT_DROP));
        count += 1;
    }
    for b in mid.keys() {
        let mut addr = [0u8; 16];
        addr[0] = *b;
        let dispatch = Cidr { addr, plen: 8 };
        push(&mut out, Some(&dispatch),
             &Target::Verdict((mid_off[b] + err_sz) as i32));
        count += 1;
    }
    push(&mut out, None, &Target::Verdict(VERDICT_RETURN));
    count += 1;
    debug_assert_eq!(base + out.len(), base + entry_chain_bytes);
    for (b, (d, leaves)) in &mid {
        debug_assert_eq!(base + out.len(), mid_off[b]);
        push(&mut out, None,
             &Target::Error(format!("{}_{:02x}", spec.entry_name, b)));
        count += 1;
        for c in d {
            push(&mut out, Some(c), &Target::Verdict(VERDICT_DROP));
            count += 1;
        }
        for b1 in leaves.keys() {
            let mut addr = [0u8; 16];
            addr[0] = *b;
            addr[1] = *b1;
            let dispatch = Cidr { addr, plen: 16 };
            push(&mut out, Some(&dispatch),
                 &Target::Verdict((leaf_off[&(*b, *b1)] + err_sz) as i32));
            count += 1;
        }
        push(&mut out, None, &Target::Verdict(VERDICT_RETURN));
        count += 1;
    }
    for (b, (_, leaves)) in &mid {
        for (b1, (d, subs)) in leaves {
            debug_assert_eq!(base + out.len(), leaf_off[&(*b, *b1)]);
            push(&mut out, None,
                 &Target::Error(format!("{}_{:02x}{:02x}", spec.entry_name, b, b1)));
            count += 1;
            for c in d {
                push(&mut out, Some(c), &Target::Verdict(VERDICT_DROP));
                count += 1;
            }
            for b2 in subs.keys() {
                let mut addr = [0u8; 16];
                addr[0] = *b;
                addr[1] = *b1;
                addr[2] = *b2;
                let dispatch = Cidr { addr, plen: 24 };
                push(&mut out, Some(&dispatch),
                     &Target::Verdict((sub_off[&(*b, *b1, *b2)] + err_sz) as i32));
                count += 1;
            }
            push(&mut out, None, &Target::Verdict(VERDICT_RETURN));
            count += 1;
        }
    }
    for (b, (_, leaves)) in &mid {
        for (b1, (_, subs)) in leaves {
            for (b2, list) in subs {
                debug_assert_eq!(base + out.len(), sub_off[&(*b, *b1, *b2)]);
                push(&mut out, None,
                     &Target::Error(format!("{}_{:02x}{:02x}{:02x}", spec.entry_name, b, b1, b2)));
                count += 1;
                for c in list {
                    push(&mut out, Some(c), &Target::Verdict(VERDICT_DROP));
                    count += 1;
                }
                push(&mut out, None, &Target::Verdict(VERDICT_RETURN));
                count += 1;
            }
        }
    }
    (out, count, uniq.len() as i64)
}

/// 探针链: ERROR 头 + 一条回环 DROP + RETURN, 无人引用不遍历,
/// 只证明内核接受本模块的 entry 编码与整表替换。
fn build_probe(spec: &Spec) -> (Vec<u8>, usize) {
    let mut out = Vec::new();
    push_entry(&mut out, spec, None, &Target::Error(spec.probe_name.to_string()));
    let lo = if spec.fam == 6 { "::1/128" } else { "127.0.0.1/32" };
    let c = parse_cidr(spec, lo).expect("loopback cidr");
    push_entry(&mut out, spec, Some(&c), &Target::Verdict(VERDICT_DROP));
    push_entry(&mut out, spec, None, &Target::Verdict(VERDICT_RETURN));
    (out, 3)
}

// ---------- 纯函数: 现表解析与布局校验 ----------

struct TableData {
    valid_hooks: u32,
    hook_entry: [u32; 5],
    underflow: [u32; 5],
    num_entries: u32,
    entries: Vec<u8>,
}

struct Layout {
    total_count: usize,
    /// (entry 偏移, verdict, verdict 字段绝对偏移) 全部 standard 跳转
    jumps: Vec<(usize, i32, usize)>,
    /// (偏移, 链名) 全部 ERROR 链头, 按偏移升序
    heads: Vec<(usize, String)>,
    /// 每条 entry 的起始偏移 (数 entry / 定位段用)
    offsets: Vec<usize>,
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

/// 走一遍 entries 校验结构并判定自家后缀; 布局不符合约定回 Err
/// (上层回退), 不做任何猜测修复。
fn analyze(spec: &Spec, table: &TableData) -> Result<Layout, String> {
    let e = &table.entries;
    let mut offsets = Vec::new();
    let mut heads: Vec<(usize, String)> = Vec::new();
    let mut jumps: Vec<(usize, i32, usize)> = Vec::new();
    let mut off = 0usize;
    while off < e.len() {
        if e.len() - off < spec.entry_hdr + TARGET_HDR {
            return Err(format!("xdirect: filter 表 entry 截断 @{} (总长 {})", off, e.len()));
        }
        let target_offset = u16::from_le_bytes(
            e[off + spec.target_off_field..off + spec.target_off_field + 2].try_into().unwrap(),
        ) as usize;
        let next_offset = u16::from_le_bytes(
            e[off + spec.target_off_field + 2..off + spec.target_off_field + 4].try_into().unwrap(),
        ) as usize;
        if target_offset < spec.entry_hdr
            || next_offset < target_offset + TARGET_HDR
            || off + next_offset > e.len()
        {
            return Err(format!(
                "xdirect: filter 表 entry 偏移非法 @{off} target={target_offset} next={next_offset}"));
        }
        let toff = off + target_offset;
        let target_size = u16::from_le_bytes(e[toff..toff + 2].try_into().unwrap()) as usize;
        if target_size < TARGET_HDR || target_offset + target_size > next_offset {
            return Err(format!("xdirect: filter 表 target 大小非法 @{off} size={target_size}"));
        }
        let name = cstr(&e[toff + 2..toff + 2 + 29]);
        if name == "ERROR" {
            if target_size < TARGET_HDR + 30 {
                return Err(format!("xdirect: ERROR target 过短 @{off}"));
            }
            let chain = cstr(&e[toff + TARGET_HDR..toff + TARGET_HDR + 30]);
            heads.push((off, chain));
        } else if name.is_empty() {
            if target_size < TARGET_HDR + 4 {
                return Err(format!("xdirect: standard target 过短 @{off}"));
            }
            let verdict = i32::from_le_bytes(
                e[toff + TARGET_HDR..toff + TARGET_HDR + 4].try_into().unwrap());
            if verdict >= 0 && (verdict as usize) >= e.len() {
                return Err(format!("xdirect: 跳转 verdict 越界 @{off} -> {verdict}"));
            }
            jumps.push((off, verdict, toff + TARGET_HDR));
        }
        offsets.push(off);
        off += next_offset;
    }
    if offsets.len() != table.num_entries as usize {
        return Err(format!(
            "xdirect: filter 表 entry 数不符 getinfo={} 实走={}",
            table.num_entries, offsets.len()));
    }
    let _ = spec;
    Ok(Layout {
        total_count: offsets.len(),
        jumps,
        heads,
        offsets,
    })
}

/// 摘除匹配链段后的保留表: 其余 entry 原序拼接, 跳转与
/// hook/underflow 重映射到新偏移。跳往被摘链段的 verdict
/// 字段位置 (新表偏移) 单独列出, 由调用方决定改指/报错。
struct Kept {
    entries: Vec<u8>,
    count: usize,
    hook_entry: [u32; 5],
    underflow: [u32; 5],
    jumps_into_removed: Vec<usize>,
    removed_any: bool,
}

fn build_kept(
    spec: &Spec,
    table: &TableData,
    layout: &Layout,
    remove: impl Fn(&str) -> bool,
) -> Result<Kept, String> {
    let e = &table.entries;
    // 链段 = ERROR 头到下一 ERROR 头 (或表尾); 首个 ERROR 头之前
    // 是 builtin 链区, 永不摘除。
    let mut removed: Vec<(usize, usize)> = Vec::new();
    for (i, (o, n)) in layout.heads.iter().enumerate() {
        if remove(n) {
            let end = layout.heads.get(i + 1).map(|(x, _)| *x).unwrap_or(e.len());
            removed.push((*o, end));
        }
    }
    let in_removed = |off: usize| removed.iter().any(|(s, en)| off >= *s && off < *en);
    let entry_end = |idx: usize| {
        layout.offsets.get(idx + 1).copied().unwrap_or(e.len())
    };
    let mut out: Vec<u8> = Vec::with_capacity(e.len());
    let mut map: HashMap<usize, usize> = HashMap::new();
    let mut count = 0usize;
    for (idx, &off) in layout.offsets.iter().enumerate() {
        if in_removed(off) {
            continue;
        }
        map.insert(off, out.len());
        out.extend_from_slice(&e[off..entry_end(idx)]);
        count += 1;
    }
    // 跳转重映射: 落点在被摘段 -> 记录待改指; 落点是保留 entry
    // 起始 -> 改新偏移; 其余 (落进 entry 中间) 报错回退。
    let mut jumps_into_removed = Vec::new();
    for (off, verdict, field) in &layout.jumps {
        if in_removed(*off) || *verdict < 0 {
            continue;
        }
        let v = *verdict as usize;
        let new_field = map[off] + (field - off);
        if in_removed(v) {
            jumps_into_removed.push(new_field);
        } else if let Some(&nv) = map.get(&v) {
            out[new_field..new_field + 4].copy_from_slice(&(nv as i32).to_le_bytes());
        } else {
            return Err(format!(
                "xdirect: 跳转 verdict 落点 @{v} 不是 entry 起始, 回退"));
        }
    }
    // r194: comefrom 回指链头偏移, 保留 entry 移位后必须同步
    // 重映射。r193 只重映射 verdict/hook/underflow, 摘掉中间
    // 自家链段后其后链 (bw_FORWARD 等) comefrom 仍指旧偏移,
    // libiptc 读 filter 表恒 abort (诊断2311)。comefrom 若是
    // hook 掩码 (<=31) 不会命中 entry 偏移表, 不受影响。
    let comefrom_off = spec.target_off_field + 4;
    for &new_off in map.values() {
        let f = new_off + comefrom_off;
        if f + 4 > out.len() { continue; }
        let cf = u32::from_le_bytes(out[f..f + 4].try_into().unwrap()) as usize;
        if cf == 0 { continue; }
        if in_removed(cf) {
            out[f..f + 4].copy_from_slice(&0u32.to_le_bytes());
        } else if let Some(&nv) = map.get(&cf) {
            out[f..f + 4].copy_from_slice(&(nv as u32).to_le_bytes());
        }
    }
    let mut hook_entry = table.hook_entry;
    let mut underflow = table.underflow;
    for i in 0..5 {
        if table.valid_hooks & (1 << i) == 0 {
            continue;
        }
        for slot in [&mut hook_entry[i], &mut underflow[i]] {
            let v = *slot as usize;
            if in_removed(v) {
                return Err(format!(
                    "xdirect: hook/underflow 落进自家链 (hook {i}), 布局异常回退"));
            }
            match map.get(&v) {
                Some(&nv) => *slot = nv as u32,
                None => {
                    return Err(format!(
                        "xdirect: hook/underflow 落点 @{v} 不是 entry 起始 (hook {i}), 回退"))
                }
            }
        }
    }
    Ok(Kept {
        entries: out,
        count,
        hook_entry,
        underflow,
        jumps_into_removed,
        removed_any: !removed.is_empty(),
    })
}

// ---------- 纯函数: 三种变换 (旧表 -> 新 entries) ----------

/// 变换结果: (新 entries, 新 entry 数, hook_entry, underflow)
type Change = (Vec<u8>, usize, [u32; 5], [u32; 5]);

/// r194: legacy 表尾固定 ERROR 哨兵 (链名空) 必须是最后一个
/// entry。r188-r193 后缀直接追加表尾把哨兵挤到表中间,
/// libiptc 读表恒 abort signal 6 (诊断2311)。拆出哨兵,
/// 新链插到哨兵之前再把哨兵放回表尾。无哨兵 (合成表) 原样。
fn split_sentinel(spec: &Spec, entries: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut off = 0usize;
    let mut last = 0usize;
    while off < entries.len() {
        if entries.len() - off < spec.entry_hdr + TARGET_HDR { break; }
        let next = u16::from_le_bytes(
            entries[off + spec.target_off_field + 2..off + spec.target_off_field + 4]
                .try_into().unwrap()) as usize;
        if next == 0 || off + next > entries.len() { break; }
        last = off;
        off += next;
    }
    if off != entries.len() || last == 0 && entries.is_empty() {
        return (entries.to_vec(), Vec::new());
    }
    let toff = last + u16::from_le_bytes(
        entries[last + spec.target_off_field..last + spec.target_off_field + 2]
            .try_into().unwrap()) as usize;
    if toff + TARGET_HDR + 30 > entries.len() {
        return (entries.to_vec(), Vec::new());
    }
    let name = cstr(&entries[toff + 2..toff + 2 + 29]);
    let chain = cstr(&entries[toff + TARGET_HDR..toff + TARGET_HDR + 30]);
    if name == "ERROR" && chain == "ERROR" { // 哨兵 errorname="ERROR"
        (entries[..last].to_vec(), entries[last..].to_vec())
    } else {
        (entries.to_vec(), Vec::new())
    }
}

/// apply: 摘旧自家链段 (无论在表何处) + 其余原序保留重映射
/// + 新后缀追加表尾。返回 (变换, 灌入数)。
fn transform_apply(
    spec: &Spec,
    table: &TableData,
    cidrs: &[String],
) -> Result<(Change, i64), String> {
    if cidrs.len() > 1_000_000 {
        return Err(format!("xdirect: CIDR 数 {} 超上限", cidrs.len()));
    }
    let layout = analyze(spec, table)?;
    let mut kept = build_kept(spec, table, &layout, |n| is_own(spec, n))?;
    // r194: 哨兵拆出, 后缀插哨兵前, 哨兵回表尾
    let (body, sentinel) = split_sentinel(spec, &kept.entries);
    kept.entries = body;
    let s = kept.entries.len();
    // 跳往旧自家链任意位置一律改到新入口第一条规则 (ERROR
    // 链头之后), 指链头会执行 ERROR target 全量 DROP。
    let err_sz = spec.entry_hdr + ERROR_TARGET_SIZE;
    for field in &kept.jumps_into_removed {
        kept.entries[*field..*field + 4]
            .copy_from_slice(&((s + err_sz) as i32).to_le_bytes());
    }
    let (suffix, suffix_count, applied) = build_suffix(spec, s, cidrs);
    kept.entries.extend_from_slice(&suffix);
    kept.entries.extend_from_slice(&sentinel);
    Ok((
        (kept.entries, kept.count + suffix_count, kept.hook_entry, kept.underflow),
        applied,
    ))
}

/// clear: 删自家链段。Ok(None)=本就没有自家链, 不必替换。
fn transform_clear(
    spec: &Spec,
    table: &TableData,
) -> Result<Option<Change>, String> {
    let layout = analyze(spec, table)?;
    let kept = build_kept(spec, table, &layout, |n| is_own(spec, n))?;
    if !kept.removed_any {
        return Ok(None);
    }
    if !kept.jumps_into_removed.is_empty() {
        return Err(format!(
            "xdirect: 保留链里还有 {} 条跳转指向 {}, 先删跳转再 clear (或 apply 空表留桩)",
            kept.jumps_into_removed.len(), spec.entry_name));
    }
    Ok(Some((kept.entries, kept.count, kept.hook_entry, kept.underflow)))
}

/// clear_force: 摘自家链段, 跳往自家链的改 RETURN (紧急恢复
/// 用)。r193 直写后 filter 表 iptables 恒 abort, 正常 clear
/// 因头链跳转指向 KDX 而报错摘不掉, 表永远坏、临时 root 又
/// 不能完整重启。改 RETURN 后头链续跑后续规则, IP 层暂时
/// 不生效但 filter 恢复可读, 随后分桶/重灌接管。
fn transform_clear_force(
    spec: &Spec,
    table: &TableData,
) -> Result<Option<Change>, String> {
    let layout = analyze(spec, table)?;
    let mut kept = build_kept(spec, table, &layout, |n| is_own(spec, n))?;
    if !kept.removed_any {
        return Ok(None);
    }
    for field in &kept.jumps_into_removed {
        kept.entries[*field..*field + 4]
            .copy_from_slice(&VERDICT_RETURN.to_le_bytes());
    }
    Ok(Some((kept.entries, kept.count, kept.hook_entry, kept.underflow)))
}

/// probe 追加: 探针链挂表尾 (自家链在表中间也不影响)。
fn transform_probe_append(
    spec: &Spec,
    table: &TableData,
) -> Result<Change, String> {
    let layout = analyze(spec, table)?;
    if layout.heads.iter().any(|(_, n)| n == spec.probe_name) {
        return Err(format!("xdirect: 探针链 {} 已存在", spec.probe_name));
    }
    let (probe, n) = build_probe(spec);
    let (mut out, sentinel) = split_sentinel(spec, &table.entries);
    out.extend_from_slice(&probe);
    out.extend_from_slice(&sentinel);
    Ok((out, layout.total_count + n, table.hook_entry, table.underflow))
}

/// probe 移除: 摘探针链段 (其后有别人的链也照摘并重映射),
/// 有人跳入时报错。Ok(None)=探针链不在表里。
fn transform_probe_remove(
    spec: &Spec,
    table: &TableData,
) -> Result<Option<Change>, String> {
    let layout = analyze(spec, table)?;
    if !layout.heads.iter().any(|(_, n)| n == spec.probe_name) {
        return Ok(None);
    }
    let kept = build_kept(spec, table, &layout, |n| n == spec.probe_name)?;
    if !kept.jumps_into_removed.is_empty() {
        return Err(format!("xdirect: 有跳转指向探针链 {}, 不移除", spec.probe_name));
    }
    Ok(Some((kept.entries, kept.count, kept.hook_entry, kept.underflow)))
}

// ---------- 内核 IO: socket / getinfo / get_entries / set_replace ----------

struct Sock {
    fd: i32,
}
impl Drop for Sock {
    fn drop(&mut self) {
        unsafe { sys::close(self.fd) };
    }
}

struct IoErr {
    errno: i32,
    msg: String,
}

fn open_sock(spec: &Spec) -> Result<Sock, String> {
    let fd = unsafe { sys::socket(spec.af, SOCK_RAW, IPPROTO_RAW) };
    if fd < 0 {
        return Err(format!(
            "xdirect: socket(AF_INET{}, SOCK_RAW) 失败 errno={} (需 root/CAP_NET_RAW)",
            if spec.fam == 6 { "6" } else { "" }, sys::errno()));
    }
    let tv: [i64; 2] = [5, 0];
    unsafe {
        sys::setsockopt(fd, 1, 20, tv.as_ptr() as *const u8, 16); // SO_RCVTIMEO
        sys::setsockopt(fd, 1, 21, tv.as_ptr() as *const u8, 16); // SO_SNDTIMEO
    }
    Ok(Sock { fd })
}

fn read_table(spec: &Spec, sock: &Sock) -> Result<TableData, String> {
    // getinfo 与 get_entries 之间表可能变大, 尺寸不符重读几轮
    let mut last = String::new();
    for _ in 0..4 {
        let mut info = vec![0u8; GETINFO_SIZE];
        info[..6].copy_from_slice(b"filter");
        let mut len = GETINFO_SIZE as u32;
        let r = unsafe {
            sys::getsockopt(sock.fd, spec.level, CTL_REPLACE_OR_INFO,
                            info.as_mut_ptr(), &mut len)
        };
        if r < 0 {
            return Err(format!(
                "xdirect: GET_INFO filter v{} 失败 errno={} (内核无 legacy xtables?)",
                spec.fam, sys::errno()));
        }
        let u32at = |o: usize| u32::from_le_bytes(info[o..o + 4].try_into().unwrap());
        let valid_hooks = u32at(32);
        let mut hook_entry = [0u32; 5];
        let mut underflow = [0u32; 5];
        for i in 0..5 {
            hook_entry[i] = u32at(36 + i * 4);
            underflow[i] = u32at(56 + i * 4);
        }
        let num_entries = u32at(76);
        let size = u32at(80) as usize;
        if size > 256 * 1024 * 1024 {
            return Err(format!("xdirect: filter 表大小异常 {size}"));
        }
        let mut buf = vec![0u8; GETENTRIES_HDR + size];
        buf[..6].copy_from_slice(b"filter");
        buf[32..36].copy_from_slice(&(size as u32).to_le_bytes());
        let mut blen = buf.len() as u32;
        let r = unsafe {
            sys::getsockopt(sock.fd, spec.level, CTL_GET_ENTRIES,
                            buf.as_mut_ptr(), &mut blen)
        };
        if r < 0 {
            last = format!("xdirect: GET_ENTRIES filter v{} 失败 errno={}",
                           spec.fam, sys::errno());
            continue; // 可能是表刚变大, 重读 getinfo 再试
        }
        let got_size = u32::from_le_bytes(buf[32..36].try_into().unwrap()) as usize;
        if got_size != size || (blen as usize) < GETENTRIES_HDR + size {
            last = format!("xdirect: GET_ENTRIES 尺寸变化 {size}->{got_size}, 重读");
            continue;
        }
        return Ok(TableData {
            valid_hooks,
            hook_entry,
            underflow,
            num_entries,
            entries: buf[GETENTRIES_HDR..GETENTRIES_HDR + size].to_vec(),
        });
    }
    Err(last)
}

/// 组装 ipt_replace 缓冲 (counters 指针字段单独填)。
fn build_replace(
    old: &TableData,
    new_entries: &[u8],
    new_count: usize,
    hook_entry: [u32; 5],
    underflow: [u32; 5],
    counters_ptr: usize,
) -> Vec<u8> {
    let mut buf = vec![0u8; REPLACE_HDR + new_entries.len()];
    buf[..6].copy_from_slice(b"filter");
    let put32 = |buf: &mut Vec<u8>, o: usize, v: u32| {
        buf[o..o + 4].copy_from_slice(&v.to_le_bytes());
    };
    put32(&mut buf, 32, old.valid_hooks);
    put32(&mut buf, 36, new_count as u32);
    put32(&mut buf, 40, new_entries.len() as u32);
    for i in 0..5 {
        put32(&mut buf, 44 + i * 4, hook_entry[i]);
        put32(&mut buf, 64 + i * 4, underflow[i]);
    }
    // num_counters 必须是旧表 entry 数: 内核把旧计数器写回
    // counters 指针处, 数目不符回 EAGAIN (表已被别人改过)
    put32(&mut buf, 84, old.num_entries);
    #[cfg(target_pointer_width = "64")]
    buf[REPLACE_COUNTERS_PTR_OFF..REPLACE_COUNTERS_PTR_OFF + 8]
        .copy_from_slice(&(counters_ptr as u64).to_le_bytes());
    #[cfg(not(target_pointer_width = "64"))]
    buf[REPLACE_COUNTERS_PTR_OFF..REPLACE_COUNTERS_PTR_OFF + 4]
        .copy_from_slice(&(counters_ptr as u32).to_le_bytes());
    buf[REPLACE_HDR..].copy_from_slice(new_entries);
    buf
}

fn replace_table(
    spec: &Spec,
    sock: &Sock,
    old: &TableData,
    change: &Change,
) -> Result<(), IoErr> {
    let (new_entries, new_count, hook_entry, underflow) = change;
    // 旧计数器回写区: 每 entry 一个 xt_counters (16 字节)
    let mut counters = vec![0u8; old.num_entries as usize * 16];
    let buf = build_replace(
        old, new_entries, *new_count, *hook_entry, *underflow,
        counters.as_mut_ptr() as usize);
    let r = unsafe {
        sys::setsockopt(sock.fd, spec.level, CTL_REPLACE_OR_INFO,
                        buf.as_ptr(), buf.len() as u32)
    };
    if r < 0 {
        let errno = sys::errno();
        return Err(IoErr {
            errno,
            msg: format!(
                "xdirect: SET_REPLACE filter v{} 被拒 errno={} (entries {}->{}, bytes {}->{})",
                spec.fam, errno, old.num_entries, new_count,
                old.entries.len(), new_entries.len()),
        });
    }
    Ok(())
}

/// 现有 xtables.lock 的 flock 守卫。r196 诊断0005: 永久 root
/// Box 启动期并发改 filter 表, 4 次无间隔重试全撞 EAGAIN,
/// xkernel 回退 ipset(不可用) 再回退分桶。只打开已存在锁文件
/// (Android 实测 /system/etc/xtables.lock), 不创建文件、不写
/// 系统分区; 开锁失败/超时则无锁继续, 靠 EAGAIN 退避兜底。
struct XtLock(Option<std::fs::File>);
impl Drop for XtLock {
    fn drop(&mut self) {
        if let Some(f) = &self.0 {
            use std::os::unix::io::AsRawFd;
            unsafe { sys::flock(f.as_raw_fd(), sys::LOCK_UN) };
        }
    }
}
fn xtables_lock() -> XtLock {
    use std::os::unix::io::AsRawFd;
    let mut paths: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("XTABLES_LOCK_FILE") {
        if !p.is_empty() { paths.push(p); }
    }
    for p in ["/system/etc/xtables.lock", "/run/xtables.lock", "/var/run/xtables.lock"] {
        paths.push(p.to_string());
    }
    for p in paths {
        // 只读打开即可 flock; 系统分区只读也不受影响。
        let Ok(f) = std::fs::File::open(&p) else { continue };
        // 最多等约 5s; 锁长期被占时不无限挂, 无锁走退避重试。
        for _ in 0..100 {
            let r = unsafe { sys::flock(f.as_raw_fd(), sys::LOCK_EX | sys::LOCK_NB) };
            if r == 0 { return XtLock(Some(f)); }
            if sys::errno() != EAGAIN { break; }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        return XtLock(None);
    }
    XtLock(None)
}

/// 读-变换-替换一轮事务; SET_REPLACE 回 EAGAIN (期间表被改)
/// 整轮重读并退避重试。plan=None 表示无需替换。
/// 调用方须已持 OP_LOCK; 本函数另持 xtables.lock 全程。
fn transact<T>(
    spec: &Spec,
    mut plan: impl FnMut(&TableData) -> Result<(Option<Change>, T), String>,
) -> Result<T, String> {
    let _xt = xtables_lock();
    let sock = open_sock(spec)?;
    let mut last = String::new();
    for attempt in 0..12 {
        let table = read_table(spec, &sock)?;
        let (change, val) = plan(&table)?;
        match change {
            None => return Ok(val),
            Some(change) => {
                match replace_table(spec, &sock, &table, &change) {
                    Ok(()) => return Ok(val),
                    Err(e) if e.errno == EAGAIN => {
                        last = e.msg;
                        // 25ms 起翻倍封顶 400ms: Box/netd 启动期
                        // 连续改表时给对方留出收尾窗口, 不立刻
                        // 连撞 4 次就回退分桶 (诊断0005)。
                        let ms = (25u64 << attempt.min(4)).min(400);
                        std::thread::sleep(std::time::Duration::from_millis(ms));
                        continue;
                    }
                    Err(e) => return Err(e.msg),
                }
            }
        }
    }
    Err(format!("{last} (重试 12 次仍 EAGAIN, 表被并发修改)"))
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    OP_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

// ---------- 对外接口 (与 kdirect 同形态) ----------

/// 灌装一族: 旧自家链段摘除, 新入口链+首字节分桶子链追加
/// 表尾, 保留链跳转/hook 重映射。
/// 返回实际灌入 CIDR 数 (无效/重复跳过不计); Err 时原表未动
/// (SET_REPLACE 原子, 失败整表保持旧样), 上层回退分桶后端。
/// cidrs 为空 = 只留入口桩链 (ERROR+RETURN), 跳转目标仍在。
pub fn apply_fam(fam: i32, cidrs: &[String]) -> Result<i64, String> {
    let spec = spec(fam)?;
    let _g = lock();
    transact(&spec, |table| {
        let (change, applied) = transform_apply(&spec, table, cidrs)?;
        Ok((Some(change), applied))
    })
}

/// r204 raw 验表: 读表数自家链头, 不经 libiptc 解析
/// (大表 iptables -S abort 会误杀刚灌好的表)。
pub fn verify(fam: i32) -> Result<usize, String> {
    let spec = spec(fam)?;
    let _g = lock();
    let sock = open_sock(&spec)?;
    let table = read_table(&spec, &sock)?;
    let layout = analyze(&spec, &table)?;
    Ok(layout.heads.iter().filter(|(_, n)| is_own(&spec, n)).count())
}

/// 移除自家链段 (入口+子链+探针)。保留链还有跳转指向时
/// Err 不动表; 本就没有自家链时 Ok 空转。
pub fn clear(fam: i32) -> Result<(), String> {
    let spec = spec(fam)?;
    let _g = lock();
    transact(&spec, |table| Ok((transform_clear(&spec, table)?, ())))
}

/// 紧急摘自家链段 (跳转改 RETURN), filter 表 abort 恢复用。
pub fn clear_force(fam: i32) -> Result<(), String> {
    let spec = spec(fam)?;
    let _g = lock();
    transact(&spec, |table| Ok((transform_clear_force(&spec, table)?, ())))
}

/// 探测一族: 表尾追加探针链再移除, 两次整表替换都成功才 Ok。
/// 残留探针链 (上次探到一半进程死) 先清掉再探。移除失败时
/// Err 里说明残留, 下一次 apply/clear 会整段清掉后缀。
pub fn probe_fam(fam: i32) -> Result<(), String> {
    let spec = spec(fam)?;
    let _g = lock();
    // 清残留探针 (若有)
    transact(&spec, |table| Ok((transform_probe_remove(&spec, table)?, ())))?;
    transact(&spec, |table| {
        Ok((Some(transform_probe_append(&spec, table)?), ()))
    })
    .map_err(|e| format!("xdirect 探针追加失败: {e}"))?;
    transact(&spec, |table| Ok((transform_probe_remove(&spec, table)?, ())))
        .map_err(|e| format!(
            "xdirect 探针链 {} 已追加但移除失败, 残留在表尾 (apply/clear 可清): {e}",
            spec.probe_name))
}

/// 探测 (v4): 与 kdirect::probe 同口径只探 v4, v6 可用性由
/// apply_fam(6)/probe_fam(6) 单独判定, 不因 v6 缺席否掉整后端。
pub fn probe() -> Result<(), String> {
    probe_fam(4)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec4() -> Spec { spec(4).unwrap() }
    fn spec6() -> Spec { spec(6).unwrap() }

    /// 合成一张 filter 表: OUTPUT 规则 (可选跳自家) + OUTPUT policy
    /// + 别人的用户链 FOO + 调用方给的尾巴。hook/underflow 指 OUTPUT。
    fn synth_table(spec: &Spec, jump_verdict: Option<i32>, tail: &[u8], tail_count: usize) -> TableData {
        let mut e = Vec::new();
        let mut count = 0usize;
        if let Some(v) = jump_verdict {
            push_entry(&mut e, spec, None, &Target::Verdict(v));
            count += 1;
        }
        let policy_off = e.len();
        push_entry(&mut e, spec, None, &Target::Verdict(-2)); // ACCEPT policy
        count += 1;
        push_entry(&mut e, spec, None, &Target::Error("FOO".into()));
        push_entry(&mut e, spec, None, &Target::Verdict(VERDICT_RETURN));
        count += 2;
        e.extend_from_slice(tail);
        count += tail_count;
        TableData {
            valid_hooks: 1 << 2, // OUTPUT
            hook_entry: [0, 0, 0, 0, 0],
            underflow: [0, 0, policy_off as u32, 0, 0],
            num_entries: count as u32,
            entries: e,
        }
    }

    fn walk(spec: &Spec, e: &[u8]) -> Vec<(usize, String, Option<i32>)> {
        // (偏移, target 名或链名, verdict)
        let mut out = Vec::new();
        let mut off = 0;
        while off < e.len() {
            let toff = off + u16::from_le_bytes(
                e[off + spec.target_off_field..off + spec.target_off_field + 2]
                    .try_into().unwrap()) as usize;
            let next = u16::from_le_bytes(
                e[off + spec.target_off_field + 2..off + spec.target_off_field + 4]
                    .try_into().unwrap()) as usize;
            let name = cstr(&e[toff + 2..toff + 31]);
            if name == "ERROR" {
                out.push((off, cstr(&e[toff + 32..toff + 62]), None));
            } else {
                let v = i32::from_le_bytes(e[toff + 32..toff + 36].try_into().unwrap());
                out.push((off, name, Some(v)));
            }
            off += next;
        }
        out
    }

    #[test]
    fn suffix_v4_buckets_and_verdicts() {
        let s = spec4();
        let cidrs: Vec<String> = [
            "1.2.3.0/24", "1.9.0.0/16", "5.0.0.0/8", "10.0.0.0/7",
            "1.2.3.0/24", "bad", "2001:db8::/32", "9.9.9.9",
        ].iter().map(|x| x.to_string()).collect();
        let (buf, count, applied) = build_suffix(&s, 1000, &cidrs);
        assert_eq!(applied, 5); // 去重 1 + 无效 2 跳过
        let w = walk(&s, &buf);
        assert_eq!(w.len(), count);
        // 入口: ERROR, 直 DROP (10/7), 分发 01/05/09, RETURN
        assert_eq!(w[0].1, "NORA_KDX4");
        assert_eq!(w[1].2, Some(VERDICT_DROP));
        let dispatch: Vec<i32> = w[2..5].iter().map(|x| x.2.unwrap()).collect();
        assert_eq!(w[5].2, Some(VERDICT_RETURN));
        // 分发 verdict 落在对应子链第一条规则 (ERROR 头+176)
        for (i, b) in [1u8, 5, 9].iter().enumerate() {
            let rel = (dispatch[i] as usize) - 1000 - 176;
            let head = w.iter().find(|x| x.0 == rel).unwrap();
            assert_eq!(head.1, format!("NORA_KDX4_{:02x}", b));
        }
        // r204 自适应: 桶内 plen>=16 仅 2 条 <=128 不下钻,
        // 一级 01 = DROP 1.2.3/24 + DROP 1.9/16 + RETURN
        let sub1 = w.iter().position(|x| x.1 == "NORA_KDX4_01").unwrap();
        assert!(!w.iter().any(|x| x.1 == "NORA_KDX4_0102"));
        assert_eq!(w[sub1 + 1].2, Some(VERDICT_DROP));
        assert_eq!(w[sub1 + 2].2, Some(VERDICT_DROP));
        assert_eq!(w[sub1 + 3].2, Some(VERDICT_RETURN));
        let drop_off = w[sub1 + 1].0;
        assert_eq!(&buf[drop_off + 4..drop_off + 8], &[1, 2, 3, 0]); // dst
        assert_eq!(&buf[drop_off + 12..drop_off + 16], &[255, 255, 255, 0]); // dmsk /24
        // entry 尺寸: ERROR 176, standard 152
        assert_eq!(w[1].0 - w[0].0, 176);
        assert_eq!(w[2].0 - w[1].0, 152);
    }

    #[test]
    fn suffix_v6_first_byte_bucket() {
        let s = spec6();
        let cidrs: Vec<String> = ["2001:db8::/32", "240e::/16", "2001:db9::/32"]
            .iter().map(|x| x.to_string()).collect();
        let (buf, count, applied) = build_suffix(&s, 0, &cidrs);
        assert_eq!(applied, 3);
        let w = walk(&s, &buf);
        assert_eq!(w.len(), count);
        assert_eq!(w[0].1, "NORA_KDX6");
        // 分发两桶 0x20 / 0x24, dst 为 2000::/8 形态
        assert_eq!(w[1].0 - w[0].0, 232); // ip6t ERROR entry
        assert_eq!(w[2].0 - w[1].0, 208); // ip6t standard entry
        let d = w[1].0;
        assert_eq!(buf[d + 16], 0x20); // dst 首字节
        assert_eq!(buf[d + 48], 0xff); // dmsk /8
        assert_eq!(buf[d + 49], 0x00);
        let heads: Vec<&str> = w.iter().map(|x| x.1.as_str())
            .filter(|n| n.starts_with("NORA_KDX6_")).collect();
        // r204 自适应: 小桶不下钻, 只有一级 20/24
        assert_eq!(heads, vec!["NORA_KDX6_20", "NORA_KDX6_24"]);
    }

    #[test]
    fn apply_appends_then_replaces_and_patches_jump() {
        let s = spec4();
        // 首灌: 无自家链, 尾部追加, head 原样保留
        let t0 = synth_table(&s, None, &[], 0);
        let head_len = t0.entries.len();
        let ((e1, c1, _, _), a1) = transform_apply(&s, &t0, &["1.2.3.0/24".into()]).unwrap();
        assert_eq!(a1, 1);
        assert_eq!(&e1[..head_len], &t0.entries[..]);
        // 模拟 OUTPUT 已挂跳转, 且误指旧子链 (后缀内偏移)
        let sub_rel = walk(&s, &e1).iter()
            .find(|x| x.1 == "NORA_KDX4_01").unwrap().0;
        // jump + policy + FOO + 旧后缀 (后缀整体后移一条 standard entry)
        let suffix = &e1[head_len..];
        let t1 = synth_table(&s, Some((sub_rel + 152) as i32), suffix, c1 - 3);
        let suffix_start = walk(&s, &t1.entries).iter()
            .find(|x| x.1 == "NORA_KDX4").unwrap().0;
        let ((e2, _c2, _, _), a2) = transform_apply(&s, &t1, &["5.6.0.0/16".into()]).unwrap();
        assert_eq!(a2, 1);
        // 跳转被修补到入口偏移, 旧子链 01 消失, 新子链 05 在
        assert_eq!(walk(&s, &e2)[0].2, Some((suffix_start + 176) as i32)); // 入口第一条规则
        let names: Vec<String> = walk(&s, &e2).into_iter().map(|x| x.1).collect();
        assert!(names.iter().any(|n| n == "NORA_KDX4_05"));
        assert!(!names.iter().any(|n| n == "NORA_KDX4_01"));
        assert!(names.iter().any(|n| n == "FOO")); // 别人的链保留
    }

    #[test]
    fn non_suffix_own_chain_relocated() {
        // 诊断2240 形态: 自家链之后挂了别人的 bw_FORWARD,
        // 旧版报错永久回退分桶; 现摘旧自家段、新后缀追加表尾,
        // bw_FORWARD 原序保留且其跳转重映射。
        let s = spec4();
        let t0 = synth_table(&s, None, &[], 0);
        let head_len = t0.entries.len(); // policy + FOO(2)
        let foo_off = 152usize; // policy standard entry 之后
        let ((e1, c1, _, _), _) =
            transform_apply(&s, &t0, &["1.2.3.0/24".into()]).unwrap();
        let mut e = e1.clone();
        push_entry(&mut e, &s, None, &Target::Error("bw_FORWARD".into()));
        push_entry(&mut e, &s, None, &Target::Verdict(foo_off as i32));
        push_entry(&mut e, &s, None, &Target::Verdict(head_len as i32)); // -> 旧 KDX
        push_entry(&mut e, &s, None, &Target::Verdict(VERDICT_RETURN));
        let t = TableData {
            num_entries: (c1 + 4) as u32,
            entries: e,
            ..synth_table(&s, None, &[], 0)
        };
        // apply: bw 保留在自家新后缀之前, 旧子链消失
        let ((e2, _c2, hook, under), a) =
            transform_apply(&s, &t, &["5.6.0.0/16".into()]).unwrap();
        assert_eq!(a, 1);
        let w = walk(&s, &e2);
        let names: Vec<&str> = w.iter().map(|x| x.1.as_str()).collect();
        let pos = |n: &str| names.iter().position(|x| *x == n).unwrap();
        assert!(pos("FOO") < pos("bw_FORWARD"));
        assert!(pos("bw_FORWARD") < pos("NORA_KDX4"));
        assert!(names.contains(&"NORA_KDX4_05"));
        assert!(!names.contains(&"NORA_KDX4_01"));
        // bw 两条跳转: ->FOO 新偏移, ->新 KDX 入口偏移
        let bw = pos("bw_FORWARD");
        assert_eq!(w[bw + 1].2, Some(w[pos("FOO")].0 as i32));
        assert_eq!(w[bw + 2].2, Some((w[pos("NORA_KDX4")].0 + 176) as i32));
        // hook/underflow 在保留区未移位
        assert_eq!(hook, t.hook_entry);
        assert_eq!(under, t.underflow);
        // clear: bw 还跳着自家链 -> 报错; 去掉该跳转后可清,
        // bw 保留且 ->FOO 重映射到新偏移
        assert!(transform_clear(&s, &t).is_err());
        let mut e3 = e1.clone();
        push_entry(&mut e3, &s, None, &Target::Error("bw_FORWARD".into()));
        push_entry(&mut e3, &s, None, &Target::Verdict(foo_off as i32));
        push_entry(&mut e3, &s, None, &Target::Verdict(VERDICT_RETURN));
        let t3 = TableData {
            num_entries: (c1 + 3) as u32,
            entries: e3,
            ..synth_table(&s, None, &[], 0)
        };
        let (cleared, _cc, _, _) = transform_clear(&s, &t3).unwrap().unwrap();
        let w = walk(&s, &cleared);
        let names: Vec<&str> = w.iter().map(|x| x.1.as_str()).collect();
        assert!(names.contains(&"bw_FORWARD"));
        assert!(!names.iter().any(|n| n.starts_with("NORA_KDX4")));
        let bw = names.iter().position(|x| *x == "bw_FORWARD").unwrap();
        let foo = names.iter().position(|x| *x == "FOO").unwrap();
        assert_eq!(w[bw + 1].2, Some(w[foo].0 as i32));
        // probe 追加/移除在自家链非表尾时照常往返
        let (pe, pc, _, _) = transform_probe_append(&s, &t).unwrap();
        let tp = TableData {
            num_entries: pc as u32,
            entries: pe,
            ..synth_table(&s, None, &[], 0)
        };
        let (back, _, _, _) = transform_probe_remove(&s, &tp).unwrap().unwrap();
        assert_eq!(back, t.entries);
    }

    #[test]
    fn clear_rules() {
        let s = spec4();
        // 无自家链: 空转
        let t0 = synth_table(&s, None, &[], 0);
        assert!(transform_clear(&s, &t0).unwrap().is_none());
        // 有后缀无跳转: 删到 head 为止
        let ((e1, c1, _, _), _) = transform_apply(&s, &t0, &["1.2.3.0/24".into()]).unwrap();
        let t1 = TableData { num_entries: c1 as u32, entries: e1, ..synth_table(&s, None, &[], 0) };
        let (cleared, cc, _, _) = transform_clear(&s, &t1).unwrap().unwrap();
        assert_eq!(cleared, t0.entries);
        assert_eq!(cc, t0.num_entries as usize);
        // 有跳转指向后缀: 报错不动
        let suffix_start = t0.entries.len();
        let suffix = &t1.entries[suffix_start..];
        let t2 = synth_table(&s, Some((suffix_start + 152) as i32), suffix, c1 - 3);
        assert!(transform_clear(&s, &t2).is_err());
    }

    #[test]
    fn probe_append_remove_roundtrip() {
        let s = spec4();
        let t0 = synth_table(&s, None, &[], 0);
        let (e1, c1, _, _) = transform_probe_append(&s, &t0).unwrap();
        assert_eq!(c1, t0.num_entries as usize + 3);
        let t1 = TableData { num_entries: c1 as u32, entries: e1, ..synth_table(&s, None, &[], 0) };
        // 重复追加报错; 移除后回到原表
        assert!(transform_probe_append(&s, &t1).is_err());
        let (back, bc, _, _) = transform_probe_remove(&s, &t1).unwrap().unwrap();
        assert_eq!(back, t0.entries);
        assert_eq!(bc, t0.num_entries as usize);
        // 有自家后缀时探针并入后缀尾, 移除只去探针不伤后缀
        let ((e2, c2, _, _), _) = transform_apply(&s, &t0, &["1.2.3.0/24".into()]).unwrap();
        let t2 = TableData { num_entries: c2 as u32, entries: e2.clone(), ..synth_table(&s, None, &[], 0) };
        let (e3, c3, _, _) = transform_probe_append(&s, &t2).unwrap();
        let t3 = TableData { num_entries: c3 as u32, entries: e3, ..synth_table(&s, None, &[], 0) };
        let (back2, _, _, _) = transform_probe_remove(&s, &t3).unwrap().unwrap();
        assert_eq!(back2, e2);
    }

    #[test]
    fn replace_header_fields() {
        let s = spec4();
        let t = synth_table(&s, None, &[], 0);
        let buf = build_replace(&t, &t.entries, t.num_entries as usize, t.hook_entry, t.underflow, 0xdead_beef);
        assert_eq!(&buf[..6], b"filter");
        let u32at = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
        assert_eq!(u32at(32), t.valid_hooks);
        assert_eq!(u32at(36), t.num_entries);
        assert_eq!(u32at(40) as usize, t.entries.len());
        assert_eq!(u32at(84), t.num_entries); // num_counters = 旧 entry 数
        #[cfg(target_pointer_width = "64")]
        assert_eq!(u64::from_le_bytes(buf[88..96].try_into().unwrap()), 0xdead_beef);
        assert_eq!(&buf[REPLACE_HDR..], &t.entries[..]);
    }

    #[test]
    fn parse_cidr_edges() {
        let s = spec4();
        // 地址按 plen 掩码归一
        let c = parse_cidr(&s, "1.2.3.99/24").unwrap();
        assert_eq!(&c.addr[..4], &[1, 2, 3, 0]);
        assert!(parse_cidr(&s, "1.2.3.0/33").is_none());
        assert!(parse_cidr(&s, "1.2.3.0/-1").is_none());
        assert_eq!(parse_cidr(&s, "0.0.0.0/0").unwrap().plen, 0);
        let s6 = spec6();
        assert!(parse_cidr(&s6, "1.2.3.0/24").is_none());
        assert_eq!(parse_cidr(&s6, "2001:db8::1").unwrap().plen, 128);
    }

    #[test]
    fn sentinel_stays_last_and_clear_force() {
        // r194 诊断2311: 表尾 ERROR 哨兵 (链名空) 必须最后,
        // 后缀/探针插哨兵前; clear_force 跳转改 RETURN。
        let s = spec4();
        let t0 = synth_table(&s, None, &[], 0);
        let mut e = t0.entries.clone();
        push_entry(&mut e, &s, None, &Target::Error("ERROR".into()));
        let t = TableData { num_entries: t0.num_entries + 1, entries: e,
            ..synth_table(&s, None, &[], 0) };
        let ((e1, c1, _, _), _) =
            transform_apply(&s, &t, &["1.2.3.0/24".into()]).unwrap();
        let w = walk(&s, &e1);
        assert_eq!(w.len(), c1);
        assert_eq!(w.last().unwrap().1, "ERROR"); // 哨兵仍在表尾
        assert!(w.iter().any(|x| x.1 == "NORA_KDX4_01"));
        // 探针也插哨兵前
        let t1 = TableData { num_entries: c1 as u32, entries: e1.clone(),
            ..synth_table(&s, None, &[], 0) };
        let (e2, _c2, _, _) = transform_probe_append(&s, &t1).unwrap();
        assert_eq!(walk(&s, &e2).last().unwrap().1, "ERROR");
        // clear_force: OUTPUT 跳自家改 RETURN, 自家链全摘, 哨兵留尾
        let kdx_first = walk(&s, &e1).iter()
            .find(|x| x.1 == "NORA_KDX4").unwrap().0 + 176;
        let t2 = synth_table(&s, Some(kdx_first as i32),
            &e1[t0.entries.len()..], c1 - 3);
        let (cleared, _cc, _, _) =
            transform_clear_force(&s, &t2).unwrap().unwrap();
        let w = walk(&s, &cleared);
        assert_eq!(w[0].2, Some(VERDICT_RETURN));
        assert!(!w.iter().any(|x| x.1.starts_with("NORA_KDX4")));
        assert_eq!(w.last().unwrap().1, "ERROR");
    }

    #[test]
    fn suffix_three_level_self_set() {
        // r205 自研集合三级: 200 条同 /24 -> 下钻到第三字节链
        let s = spec4();
        let cidrs: Vec<String> = (0..200).map(|i| format!("1.2.3.{i}/32")).collect();
        let (buf, count, applied) = build_suffix(&s, 0, &cidrs);
        assert_eq!(applied, 200);
        let w = walk(&s, &buf);
        assert_eq!(w.len(), count);
        let names: Vec<&str> = w.iter().map(|x| x.1.as_str()).collect();
        assert!(names.contains(&"NORA_KDX4_01"));
        assert!(names.contains(&"NORA_KDX4_0102"));
        assert!(names.contains(&"NORA_KDX4_010203"));
        // 叶链 0102 只剩分发+RETURN, 不再平铺 200 条
        let leaf = names.iter().position(|n| *n == "NORA_KDX4_0102").unwrap();
        assert_eq!(w[leaf + 2].2, Some(VERDICT_RETURN));
        // 子链分发 dst=1.2.3.0/24
        let d = w[leaf + 1].0;
        assert_eq!(&buf[d + 4..d + 8], &[1, 2, 3, 0]);
        assert_eq!(&buf[d + 12..d + 16], &[255, 255, 255, 0]);
    }
}
