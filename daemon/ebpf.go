package main

// fix54r4: eBPF IP-block backend (r4 preferred backend). A hand-written
// minimal bpf(2) loader plus a cgroup_skb egress program assembled from
// an instruction array in Go — no cilium/ebpf, no .o/ELF parsing, no
// bpffs pinning (/sys/fs/bpf is SELinux-denied on the target device).
// The daemon holds the map/prog fds; the script side only flips
// ipblk.backend to "ebpf" (with IPBLK_MODE=2) and reads
// ipblk.ebpf.state back.
//
// Program logic (fail-open everywhere except an explicit hit):
//   - Packets carrying EbpfExemptMark in skb->mark always allowed.
//     The script side tags uid-0 (root / proxy core) traffic in
//     mangle OUTPUT with -j MARK --set-xmark <mark>/<mark> (masked
//     set, so other fwmark bits — e.g. the proxy core's routing
//     marks — survive); the program checks
//     (mark & EbpfExemptMark) == EbpfExemptMark. This replaced
//     bpf_get_current_uid_gid (#15), which the verifier rejects for
//     BPF_PROG_TYPE_CGROUP_SKB (that helper is only available to
//     program types with a current-task context; cgroup_skb has
//     none). DEGRADATION: if the script does not install the MARK
//     rule (old script, rule install failed, or a later mangle rule
//     overwrites the mark bits), root/proxy-core traffic is NOT
//     exempt — its UDP/443 to a listed dst is dropped and counted
//     exactly like app traffic. Nothing else changes: the program
//     still only ever drops UDP/443 (plus non-first v4 fragments)
//     to listed destinations.
//   - first 64 bytes via bpf_skb_load_bytes (cgroup_skb skb starts at
//     the IP header, no Ethernet header); load failure => allow.
//   - IPv4: proto != UDP(17) => allow; ihl != 20 (IP options) =>
//     allow (SNI/QUIC-Initial parsing is the fallback; fixed offsets
//     keep the verifier story trivial); dst LPM-trie miss => allow;
//     hit && (frag offset > 0 || UDP dport == 443) => drop + count.
//   - IPv6: nexthdr != 17 => allow (extension headers not walked,
//     same fallback); dst v6 LPM miss => allow; hit && dport == 443
//     => drop + count.
//   Return 0 = drop, 1 = allow. The program can only ever drop
//   UDP/443 (plus non-first v4 fragments to a listed dst, which carry
//   no UDP header to check).
//
// Maps: v4/v6 LPM tries (key = prefixlen u32 native-endian + addr in
// network order, value u8), max_entries 16384, BPF_F_NO_PREALLOC.
// List entries go in as full-length /32 and /128 (the list file is
// bare IPs; aggregation happens script-side in gather, and a trie
// lookup is O(prefix) either way — full-length keeps the daemon side
// exact and trivially testable). Counter map is a plain ARRAY (not
// per-cpu): drops are the only writers, the program bumps it with an
// atomic XADD, and userspace readback is a plain 8-byte value with no
// nr_cpus dependency. index 0 = v4 drops, 1 = v6 drops.
//
// Attach: cgroup v2 root, BPF_CGROUP_INET_EGRESS first,
// BPF_F_ALLOW_MULTI. Real device (2026-12-12, kernel 6.12 Android):
// egress already holds one foreign program attached single-mode
// (flags=0, presumably netd), so ALLOW_MULTI coexistence is refused
// with EPERM and a flags=0 attach would REPLACE it — never done.
// Before attaching, every hook is queried (attach_flags + each
// prog's name/tag/type): stale "nora_ebpf" programs from a crashed
// daemon are detached first (all three hooks, before any attach; a
// detach failure aborts the load with the reason), foreign programs
// are never kicked. When egress cannot coexist, the fallback hook
// is cgroup sock_addr UDP sendmsg (BPF_CGROUP_UDP4_SENDMSG /
// UDP6_SENDMSG, two programs sharing the same maps/counter): dst
// port 443 + LPM hit + uid != 0 (bpf_get_current_uid_gid #15 —
// sock_addr programs run in the sender's syscall context, unlike
// cgroup_skb, so the helper is available there; if a kernel's
// verifier still rejects it, the whole sendmsg route fails honestly
// — there is deliberately no uid-less variant, it would drop the
// proxy core's own UDP/443). NOTE: closing the prog fd does NOT
// detach a cgroup program — the cgroup holds a reference — so
// detach is always explicit (mode/backend off, daemon shutdown,
// --ebpf-detach).

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ---- bpf(2) constants (linux/bpf.h) ----

const (
	bpfCmdMapCreate      = 0
	bpfCmdMapLookup      = 1
	bpfCmdMapUpdate      = 2
	bpfCmdMapDelete      = 3
	bpfCmdProgLoad       = 5
	bpfCmdProgAttach     = 8
	bpfCmdProgDetach     = 9
	bpfCmdProgGetFDByID  = 13
	bpfCmdObjGetInfoByFD = 15
	bpfCmdProgQuery      = 16

	bpfMapTypeArray   = 2
	bpfMapTypeLPMTrie = 11

	bpfProgTypeCgroupSKB      = 8  // BPF_PROG_TYPE_CGROUP_SKB
	bpfProgTypeCgroupSockAddr = 18 // BPF_PROG_TYPE_CGROUP_SOCK_ADDR
	bpfCgroupInetEgress       = 1  // BPF_CGROUP_INET_EGRESS (ingress=0)
	bpfCgroupUDP4Sendmsg      = 14 // BPF_CGROUP_UDP4_SENDMSG
	bpfCgroupUDP6Sendmsg      = 15 // BPF_CGROUP_UDP6_SENDMSG
	bpfFNoPrealloc            = 1
	bpfFAllowMulti            = 2
	bpfPseudoMapFD            = 1
	ebpfProgName              = "nora_ebpf"
	ebpfMaxEntries            = 16384
	ebpfCounterEntries        = 2
	ebpfStateFile             = "ipblk.ebpf.state" // fix54r4
	ebpfBackendFile           = "ipblk.backend"
	ebpfListFile              = "ipblock.list"
	// Helper ids (enum bpf_func_id, linux/bpf.h). Only these two
	// are used, and both are in the cgroup_skb allowlist
	// (cg_skb_func_proto in net/core/filter.c: map_lookup_elem is
	// generic, skb_load_bytes comes via the sk_filter base proto).
	// bpf_get_current_uid_gid (#15) is NOT — do not re-add it.
	ebpfHelperMapLookup    = 1  // BPF_FUNC_map_lookup_elem
	ebpfHelperSKBLoadBytes = 26 // BPF_FUNC_skb_load_bytes
	// BPF_FUNC_get_current_uid_gid: NOT available to cgroup_skb
	// (no current-task context), but available to cgroup
	// sock_addr (runs in the sender's sendmsg syscall context).
	// Only the sendmsg programs may call it.
	ebpfHelperGetCurrentUIDGID = 15

	// Hook names recorded in ipblk.ebpf.state (hook=...).
	ebpfHookCgroupSKB = "cgroup_skb"
	ebpfHookSockAddr  = "sock_addr"
	ebpfHookNone      = "none"
)

// offsetof(struct bpf_sock_addr, ...) in linux/bpf.h, verified
// against the system header: user_family(0) user_ip4(4)
// user_ip6(8, 4x__u32) user_port(24) type(32) protocol(36).
// user_family only allows 4-byte reads; the program uses u32
// loads throughout, reading user_port as one u32 (network-order
// port in the first two bytes) normalised with END32+RSH16.
const (
	ebpfSockAddrFamilyOffset = 0
	ebpfSockAddrIP4Offset    = 4
	ebpfSockAddrIP6Offset    = 8
	ebpfSockAddrPortOffset   = 24
)

// EbpfExemptMark is the fwmark tag the script side must set on
// uid-0 (root / proxy core) packets in mangle OUTPUT for the eBPF
// program to exempt them:
//
//	iptables -t mangle -A OUTPUT -m owner --uid-owner 0 \
//	    -j MARK --set-xmark 0x4e520010/0x4e520010
//	ip6tables (same)
//
// 0x4e52 = "NR". The masked set/check pair preserves unrelated
// fwmark bits. Exported (capitalised) so the value has exactly one
// definition the script side is written against; keep the script's
// copy in sync with this constant.
const EbpfExemptMark = 0x4e520010

// ebpfSkbMarkOffset is offsetof(struct __sk_buff, mark) in
// linux/bpf.h: len(0) pkt_type(4) mark(8) queue_mapping(12)
// protocol(16) ... — all __u32. Verified against the system header
// with offsetof(). Reading mark (size 4) is allowed for
// cgroup_skb: cg_skb_is_valid_access only rejects
// tc_classid/data_meta/flow_keys (and data/data_end for unpriv)
// and defers the rest to bpf_skb_is_valid_access.
const ebpfSkbMarkOffset = 8

// ebpfCgroupPath is a var so tests/probe tooling can point elsewhere;
// production always uses the cgroup v2 root.
var ebpfCgroupPath = "/sys/fs/cgroup"

// ---- instruction encoding ----

// bpfInsn is one 8-byte eBPF instruction (struct bpf_insn).
type bpfInsn struct {
	code uint8
	regs uint8 // dst | src<<4
	off  int16
	imm  int32
}

func (in bpfInsn) dst() uint8 { return in.regs & 0x0f }
func (in bpfInsn) src() uint8 { return in.regs >> 4 }

func serializeInsns(insns []bpfInsn) []byte {
	out := make([]byte, 0, len(insns)*8)
	var tmp [8]byte
	for _, in := range insns {
		tmp[0] = in.code
		tmp[1] = in.regs
		binary.NativeEndian.PutUint16(tmp[2:4], uint16(in.off))
		binary.NativeEndian.PutUint32(tmp[4:8], uint32(in.imm))
		out = append(out, tmp[:]...)
	}
	return out
}

// Opcodes used below (linux/bpf_common.h + bpf.h).
const (
	opLDImm64   = 0x18 // LD|DW|IMM
	opLDXB      = 0x71 // LDX|B|MEM
	opLDXH      = 0x69 // LDX|H|MEM
	opLDXW      = 0x61 // LDX|W|MEM
	opSTW       = 0x62 // ST|W|MEM (imm)
	opSTXW      = 0x63 // STX|W|MEM
	opSTXDWXadd = 0xdb // STX|DW|XADD
	opAdd64Imm  = 0x07 // ALU64|ADD|K
	opAnd64Imm  = 0x57 // ALU64|AND|K
	opRsh64Imm  = 0x77 // ALU64|RSH|K
	opMov64Imm  = 0xb7 // ALU64|MOV|K
	opMov64Reg  = 0xbf // ALU64|MOV|X
	opEnd16BE   = 0xdc // ALU|END|TO_BE, imm=16
	opJA        = 0x05 // JMP|JA
	opJEQ64     = 0x15 // JMP|JEQ|K
	opJNE64     = 0x55 // JMP|JNE|K
	opJEQ32     = 0x16 // JMP32|JEQ|K
	opCall      = 0x85 // JMP|CALL
	opExit      = 0x95 // JMP|EXIT
)

// asm is a tiny two-pass assembler: emit instructions, mark labels,
// patch jump offsets (off = target - index - 1) at build time.
type asm struct {
	insns  []bpfInsn
	labels map[string]int
	fixups []struct {
		idx   int
		label string
	}
}

func newAsm() *asm { return &asm{labels: map[string]int{}} }

func (a *asm) label(name string) { a.labels[name] = len(a.insns) }

func (a *asm) emit(code, dst, src uint8, off int16, imm int32) {
	a.insns = append(a.insns, bpfInsn{code: code, regs: dst | src<<4, off: off, imm: imm})
}

func (a *asm) jump(code, dst uint8, imm int32, label string) {
	a.fixups = append(a.fixups, struct {
		idx   int
		label string
	}{len(a.insns), label})
	a.emit(code, dst, 0, 0, imm)
}

// ldMapFD emits the ld_imm64 pair the kernel rewrites into a map
// pointer (src_reg = BPF_PSEUDO_MAP_FD, imm = fd).
func (a *asm) ldMapFD(dst uint8, fd int) {
	a.emit(opLDImm64, dst, bpfPseudoMapFD, 0, int32(fd))
	a.emit(0, 0, 0, 0, 0)
}

func (a *asm) build() []bpfInsn {
	for _, f := range a.fixups {
		target, ok := a.labels[f.label]
		if !ok {
			panic("ebpf asm: unknown label " + f.label)
		}
		a.insns[f.idx].off = int16(target - f.idx - 1)
	}
	return a.insns
}

// buildEbpfProgram assembles the cgroup_skb egress program with the
// three map fds patched in. Stack layout (r10 = frame pointer):
//
//	r10-64 .. r10-1   packet head buffer (64 bytes)
//	r10-88 .. r10-69  v6 LPM key (prefixlen u32 + 16-byte addr)
//	r10-96 .. r10-89  v4 LPM key / counter key (8 bytes)
//
// r6 = skb ctx, r7 = v4 frag offset, r8 = counter index — all
// callee-saved across helper calls.
//
// Helper/ctx audit (cgroup_skb allowlist): the ONLY helper calls
// are map_lookup_elem (#1, x3: v4/v6 trie + counter) and
// skb_load_bytes (#26, x1). The ONLY ctx field access is the
// 4-byte read of skb->mark at offset 8 below; packet bytes come
// from skb_load_bytes into the stack, never via ctx data/data_end
// direct packet access. Everything else is stack (r10-relative)
// loads/stores and ALU/jump on scalars.
func buildEbpfProgram(map4FD, map6FD, counterFD int) []bpfInsn {
	a := newAsm()
	// r6 = ctx; exempt-mark check: (skb->mark & EbpfExemptMark)
	// == EbpfExemptMark => allow. LDX|W zero-extends, and the mark
	// value fits a positive int32, so the AND/JEQ immediates
	// (sign-extended by the ALU) compare cleanly.
	a.emit(opMov64Reg, 6, 1, 0, 0)
	a.emit(opLDXW, 1, 6, ebpfSkbMarkOffset, 0) // r1 = skb->mark
	a.emit(opAnd64Imm, 1, 0, 0, EbpfExemptMark)
	a.jump(opJEQ64, 1, EbpfExemptMark, "allow")
	// bpf_skb_load_bytes(ctx, 0, buf, 64); failure => allow.
	a.emit(opMov64Reg, 1, 6, 0, 0)
	a.emit(opMov64Imm, 2, 0, 0, 0)
	a.emit(opMov64Reg, 3, 10, 0, 0)
	a.emit(opAdd64Imm, 3, 0, 0, -64)
	a.emit(opMov64Imm, 4, 0, 0, 64)
	a.emit(opCall, 0, 0, 0, ebpfHelperSKBLoadBytes)
	a.jump(opJNE64, 0, 0, "allow")
	// version = buf[0] >> 4
	a.emit(opLDXB, 1, 10, -64, 0)
	a.emit(opMov64Reg, 2, 1, 0, 0)
	a.emit(opRsh64Imm, 2, 0, 0, 4)
	a.jump(opJEQ64, 2, 4, "v4")
	a.jump(opJEQ64, 2, 6, "v6")
	a.jump(opJA, 0, 0, "allow")

	// ---- IPv4 ----
	a.label("v4")
	a.emit(opLDXB, 1, 10, -64+9, 0) // protocol
	a.jump(opJNE64, 1, 17, "allow")
	a.emit(opLDXB, 1, 10, -64, 0) // version|ihl
	a.emit(opAnd64Imm, 1, 0, 0, 0x0f)
	a.jump(opJNE64, 1, 5, "allow")  // ihl != 20: options, fail-open
	a.emit(opLDXH, 7, 10, -64+6, 0) // flags+frag offset
	a.emit(opEnd16BE, 7, 0, 0, 16)
	a.emit(opAnd64Imm, 7, 0, 0, 0x1fff)
	// key4 = {32, dst}
	a.emit(opSTW, 10, 0, -96, 32)
	a.emit(opLDXW, 1, 10, -64+16, 0)
	a.emit(opSTXW, 10, 1, -92, 0)
	a.ldMapFD(1, map4FD)
	a.emit(opMov64Reg, 2, 10, 0, 0)
	a.emit(opAdd64Imm, 2, 0, 0, -96)
	a.emit(opCall, 0, 0, 0, ebpfHelperMapLookup)
	a.jump(opJEQ64, 0, 0, "allow")   // miss
	a.jump(opJNE64, 7, 0, "drop4")   // non-first fragment to listed dst
	a.emit(opLDXH, 1, 10, -64+22, 0) // UDP dport at 20+2
	a.emit(opEnd16BE, 1, 0, 0, 16)
	a.jump(opJNE64, 1, 443, "allow")
	a.label("drop4")
	a.emit(opMov64Imm, 8, 0, 0, 0)
	a.jump(opJA, 0, 0, "count")

	// ---- IPv6 ----
	a.label("v6")
	a.emit(opLDXB, 1, 10, -64+6, 0) // nexthdr (ext headers not walked)
	a.jump(opJNE64, 1, 17, "allow")
	// key6 = {128, dst}
	a.emit(opSTW, 10, 0, -88, 128)
	for i := 0; i < 4; i++ {
		a.emit(opLDXW, 1, 10, int16(-64+24+4*i), 0)
		a.emit(opSTXW, 10, 1, int16(-84+4*i), 0)
	}
	a.ldMapFD(1, map6FD)
	a.emit(opMov64Reg, 2, 10, 0, 0)
	a.emit(opAdd64Imm, 2, 0, 0, -88)
	a.emit(opCall, 0, 0, 0, ebpfHelperMapLookup)
	a.jump(opJEQ64, 0, 0, "allow")   // miss
	a.emit(opLDXH, 1, 10, -64+42, 0) // UDP dport at 40+2
	a.emit(opEnd16BE, 1, 0, 0, 16)
	a.jump(opJNE64, 1, 443, "allow")
	a.emit(opMov64Imm, 8, 0, 0, 1) // r8=1 (fix54r9: was src_reg=1, verifier BPF_MOV reserved-fields)

	// ---- count + drop ----
	a.label("count")
	a.emit(opSTXW, 10, 8, -96, 0) // counter key = index in r8
	a.ldMapFD(1, counterFD)
	a.emit(opMov64Reg, 2, 10, 0, 0)
	a.emit(opAdd64Imm, 2, 0, 0, -96)
	a.emit(opCall, 0, 0, 0, ebpfHelperMapLookup)
	a.jump(opJEQ64, 0, 0, "drop") // counter missing: still drop
	a.emit(opMov64Imm, 1, 0, 0, 1)
	a.emit(opSTXDWXadd, 0, 1, 0, 0) // atomic += 1
	a.label("drop")
	a.emit(opMov64Imm, 0, 0, 0, 0)
	a.emit(opExit, 0, 0, 0, 0)
	a.label("allow")
	a.emit(opMov64Imm, 0, 0, 0, 1)
	a.emit(opExit, 0, 0, 0, 0)
	return a.build()
}

// buildEbpfSendmsgProgram assembles one cgroup sock_addr UDP
// sendmsg program (family 4 for BPF_CGROUP_UDP4_SENDMSG, 6 for
// UDP6_SENDMSG) sharing the egress program's LPM trie + counter.
// Return 0 = drop (sendmsg fails with EPERM), 1 = allow.
//
// Logic (fail-open except an explicit hit): uid 0 (root / proxy
// core) always allowed — bpf_get_current_uid_gid is available in
// sock_addr context; family mismatch, dst port != 443, or LPM miss
// allowed; port 443 + listed dst + uid != 0 drops and counts
// (counter index 0 for v4, 1 for v6, same as egress).
//
// ctx audit: the only ctx accesses are u32 loads of
// user_family@0, user_ip4@4 / user_ip6@8..20, user_port@24.
// user_port holds the port in network byte order in its first two
// bytes; LDXW + END32(TO_BE) + RSH16 normalises it to the host
// port on either endianness (LE: 0x0000bb01 -> 0x01bb0000 -> 443;
// BE: 0x01bb0000 -> nop -> 443). user_ip4/user_ip6 words are
// copied verbatim into the trie key, so the address bytes stay in
// network order exactly like the egress program's skb dst copy.
// Helpers: get_current_uid_gid (#15) once, map_lookup_elem (#1)
// twice. Stack: v6 key r10-88.., v4 key / counter key r10-96...
func buildEbpfSendmsgProgram(family, mapFD, counterFD int) []bpfInsn {
	a := newAsm()
	a.emit(opMov64Reg, 6, 1, 0, 0) // r6 = ctx (survives helper calls)
	a.emit(opCall, 0, 0, 0, ebpfHelperGetCurrentUIDGID)
	a.jump(opJEQ32, 0, 0, "allow") // uid (low 32 bits) == 0: exempt
	wantFamily := int32(unix.AF_INET)
	if family == 6 {
		wantFamily = unix.AF_INET6
	}
	a.emit(opLDXW, 1, 6, ebpfSockAddrFamilyOffset, 0)
	a.jump(opJNE64, 1, wantFamily, "allow")
	a.emit(opLDXW, 1, 6, ebpfSockAddrPortOffset, 0) // user_port u32
	a.emit(opEnd16BE, 1, 0, 0, 32)                  // END|TO_BE, imm=32
	a.emit(opRsh64Imm, 1, 0, 0, 16)
	a.jump(opJNE64, 1, 443, "allow")
	keyOff := int16(-96)
	counterIdx := int32(0)
	if family == 4 {
		a.emit(opSTW, 10, 0, -96, 32) // key4 = {32, user_ip4}
		a.emit(opLDXW, 1, 6, ebpfSockAddrIP4Offset, 0)
		a.emit(opSTXW, 10, 1, -92, 0)
	} else {
		keyOff = -88
		counterIdx = 1
		a.emit(opSTW, 10, 0, -88, 128) // key6 = {128, user_ip6}
		for i := 0; i < 4; i++ {
			a.emit(opLDXW, 1, 6, int16(ebpfSockAddrIP6Offset+4*i), 0)
			a.emit(opSTXW, 10, 1, int16(-84+4*i), 0)
		}
	}
	a.ldMapFD(1, mapFD)
	a.emit(opMov64Reg, 2, 10, 0, 0)
	a.emit(opAdd64Imm, 2, 0, 0, int32(keyOff))
	a.emit(opCall, 0, 0, 0, ebpfHelperMapLookup)
	a.jump(opJEQ64, 0, 0, "allow") // miss
	// count + drop (same counter map as the egress program)
	a.emit(opSTW, 10, 0, -96, counterIdx)
	a.ldMapFD(1, counterFD)
	a.emit(opMov64Reg, 2, 10, 0, 0)
	a.emit(opAdd64Imm, 2, 0, 0, -96)
	a.emit(opCall, 0, 0, 0, ebpfHelperMapLookup)
	a.jump(opJEQ64, 0, 0, "drop") // counter missing: still drop
	a.emit(opMov64Imm, 1, 0, 0, 1)
	a.emit(opSTXDWXadd, 0, 1, 0, 0) // atomic += 1
	a.label("drop")
	a.emit(opMov64Imm, 0, 0, 0, 0)
	a.emit(opExit, 0, 0, 0, 0)
	a.label("allow")
	a.emit(opMov64Imm, 0, 0, 0, 1)
	a.emit(opExit, 0, 0, 0, 0)
	return a.build()
}

// ---- bpf(2) syscall plumbing ----

// bpfAttr is union bpf_attr (144 bytes in current linux/bpf.h;
// zeroed trailing bytes are accepted by older kernels too). Fields
// are poked at the offsets from linux/bpf.h for each command.
type bpfAttr [144]byte

func (at *bpfAttr) u32(off int, v uint32) { binary.NativeEndian.PutUint32(at[off:], v) }
func (at *bpfAttr) u64(off int, v uint64) { binary.NativeEndian.PutUint64(at[off:], v) }
func (at *bpfAttr) ptr(off int, p unsafe.Pointer) {
	binary.NativeEndian.PutUint64(at[off:], uint64(uintptr(p)))
}
func (at *bpfAttr) getU32(off int) uint32 { return binary.NativeEndian.Uint32(at[off:]) }

func bpfSyscall(cmd uintptr, at *bpfAttr) (uintptr, error) {
	r, _, errno := unix.Syscall(unix.SYS_BPF, cmd,
		uintptr(unsafe.Pointer(&at[0])), uintptr(len(at)))
	if errno != 0 {
		return r, errno
	}
	return r, nil
}

func ebpfCreateMap(mapType uint32, keySize, valueSize, maxEntries, flags uint32, name string) (int, error) {
	var at bpfAttr
	at.u32(0, mapType)
	at.u32(4, keySize)
	at.u32(8, valueSize)
	at.u32(12, maxEntries)
	at.u32(16, flags)
	copy(at[28:44], name) // map_name[16]
	fd, err := bpfSyscall(bpfCmdMapCreate, &at)
	if err != nil {
		return -1, err
	}
	return int(fd), nil
}

func ebpfLoadProg(insns []bpfInsn, progType, expectedAttachType uint32) (int, error) {
	raw := serializeInsns(insns)
	license := []byte("GPL\x00")
	logBuf := make([]byte, 64*1024)
	var at bpfAttr
	at.u32(0, progType)
	at.u32(4, uint32(len(insns)))
	at.ptr(8, unsafe.Pointer(&raw[0]))
	at.ptr(16, unsafe.Pointer(&license[0]))
	at.u32(24, 1) // log_level
	at.u32(28, uint32(len(logBuf)))
	at.ptr(32, unsafe.Pointer(&logBuf[0]))
	copy(at[48:64], ebpfProgName)  // prog_name[16]
	at.u32(68, expectedAttachType) // expected_attach_type
	fd, err := bpfSyscall(bpfCmdProgLoad, &at)
	if err != nil {
		return -1, fmt.Errorf("%w log:%s", err, ebpfLogExcerpt(logBuf))
	}
	return int(fd), nil
}

// ebpfLogExcerpt keeps the tail of the verifier log, flattened to one
// line, for the state file / probe output / daemon.log.
func ebpfLogExcerpt(logBuf []byte) string {
	s := strings.TrimRight(string(logBuf), "\x00 \n")
	if s == "" {
		return "-"
	}
	lines := strings.Split(s, "\n")
	if len(lines) > 4 {
		lines = lines[len(lines)-4:]
	}
	return ebpfSanitize(strings.Join(lines, " | "), 300)
}

func ebpfAttach(cgFD, progFD int, attachType, flags uint32) error {
	var at bpfAttr
	at.u32(0, uint32(cgFD))
	at.u32(4, uint32(progFD))
	at.u32(8, attachType)
	at.u32(12, flags)
	_, err := bpfSyscall(bpfCmdProgAttach, &at)
	return err
}

func ebpfDetach(cgFD, progFD int, attachType uint32) error {
	var at bpfAttr
	at.u32(0, uint32(cgFD))
	at.u32(4, uint32(progFD))
	at.u32(8, attachType)
	_, err := bpfSyscall(bpfCmdProgDetach, &at)
	if err != nil {
		// Some kernels want the multi flag echoed back on detach.
		at.u32(12, bpfFAllowMulti)
		_, err = bpfSyscall(bpfCmdProgDetach, &at)
	}
	return err
}

// ebpfProgInfo is one attached program as reported by
// BPF_OBJ_GET_INFO_BY_FD (struct bpf_prog_info: type@0, id@4,
// tag@8[8], name@64[16]).
type ebpfProgInfo struct {
	id       uint32
	name     string // "" when the info lookup failed
	progType uint32
	tag      string // hex, "" when unknown
}

func (pi ebpfProgInfo) own() bool { return pi.name == ebpfProgName }

// describe renders one existing program for the why string, e.g.
// "netd_egress(type=8,tag=0123abcd)" or "unknown#42".
func (pi ebpfProgInfo) describe() string {
	name := pi.name
	if name == "" {
		name = fmt.Sprintf("unknown#%d", pi.id)
	}
	if pi.tag == "" {
		return name
	}
	return fmt.Sprintf("%s(type=%d,tag=%s)", name, pi.progType, pi.tag)
}

// ebpfHookQuery is a BPF_PROG_QUERY result for one cgroup hook:
// the hook's attach_flags (attr offset 12) plus every attached
// program's identity.
type ebpfHookQuery struct {
	attachFlags uint32
	progs       []ebpfProgInfo
}

// ebpfQueryHook queries one hook. A prog whose info lookup fails is
// still listed (name "" => treated as foreign, never kicked).
func ebpfQueryHook(cgFD int, attachType uint32) (ebpfHookQuery, error) {
	ids := make([]uint32, 64)
	var at bpfAttr
	at.u32(0, uint32(cgFD)) // query.target_fd
	at.u32(4, attachType)   // query.attach_type
	// query.query_flags @8 stays 0; query.attach_flags @12 is
	// filled in by the kernel; query.prog_ids @16, prog_cnt @24.
	at.ptr(16, unsafe.Pointer(&ids[0]))
	at.u32(24, uint32(len(ids)))
	if _, err := bpfSyscall(bpfCmdProgQuery, &at); err != nil {
		return ebpfHookQuery{}, err
	}
	q := ebpfHookQuery{attachFlags: at.getU32(12)}
	n := int(at.getU32(24))
	if n > len(ids) {
		n = len(ids)
	}
	for _, id := range ids[:n] {
		info, err := ebpfProgInfoByID(id)
		if err != nil {
			info = ebpfProgInfo{id: id}
		}
		q.progs = append(q.progs, info)
	}
	return q, nil
}

// ebpfQueryAttached returns prog ids on the egress hook (kept for
// callers that only need ids). Best-effort.
func ebpfQueryAttached(cgFD int) ([]uint32, error) {
	q, err := ebpfQueryHook(cgFD, bpfCgroupInetEgress)
	if err != nil {
		return nil, err
	}
	ids := make([]uint32, len(q.progs))
	for i, pi := range q.progs {
		ids[i] = pi.id
	}
	return ids, nil
}

// ebpfProgInfoByID resolves a prog id via BPF_PROG_GET_FD_BY_ID +
// BPF_OBJ_GET_INFO_BY_FD. Needs privilege; error => unknown.
func ebpfProgInfoByID(id uint32) (ebpfProgInfo, error) {
	var at bpfAttr
	at.u32(0, id)
	fd, err := bpfSyscall(bpfCmdProgGetFDByID, &at)
	if err != nil {
		return ebpfProgInfo{id: id}, err
	}
	defer unix.Close(int(fd))
	info := make([]byte, 256)
	var at2 bpfAttr
	at2.u32(0, uint32(fd))
	at2.u32(4, uint32(len(info)))
	at2.ptr(8, unsafe.Pointer(&info[0]))
	if _, err := bpfSyscall(bpfCmdObjGetInfoByFD, &at2); err != nil {
		return ebpfProgInfo{id: id}, err
	}
	name := info[64:80]
	if i := strings.IndexByte(string(name), 0); i >= 0 {
		name = name[:i]
	}
	return ebpfProgInfo{
		id:       id,
		name:     string(name),
		progType: binary.NativeEndian.Uint32(info[0:4]),
		tag:      fmt.Sprintf("%x", info[8:12]), // first 4 tag bytes
	}, nil
}

// ebpfProgNameByID resolves a prog id to its name ("" on error).
func ebpfProgNameByID(id uint32) (string, error) {
	info, err := ebpfProgInfoByID(id)
	return info.name, err
}

// ---- hook ownership classification (pure, unit-tested) ----

type ebpfHookClass int

const (
	ebpfHookEmpty         ebpfHookClass = iota // nothing attached
	ebpfHookStaleOwn                           // only our stale prog(s)
	ebpfHookForeignMulti                       // foreign prog(s), ALLOW_MULTI: coexist
	ebpfHookForeignSingle                      // foreign prog, flags=0: cannot coexist, never kick
)

// ebpfClassifyHook splits a query result into own/foreign and
// decides coexistence. Unknown-name progs count as foreign.
func ebpfClassifyHook(q ebpfHookQuery) (class ebpfHookClass, own, foreign []ebpfProgInfo) {
	for _, pi := range q.progs {
		if pi.own() {
			own = append(own, pi)
		} else {
			foreign = append(foreign, pi)
		}
	}
	switch {
	case len(foreign) == 0 && len(own) == 0:
		return ebpfHookEmpty, own, foreign
	case len(foreign) == 0:
		return ebpfHookStaleOwn, own, foreign
	case q.attachFlags&bpfFAllowMulti != 0:
		return ebpfHookForeignMulti, own, foreign
	default:
		return ebpfHookForeignSingle, own, foreign
	}
}

// ebpfDescribeHook renders a query for the why string, e.g.
// "existing=netd_egress(type=8,tag=0123abcd) flags=0 single-mode".
func ebpfDescribeHook(q ebpfHookQuery) string {
	mode := "single-mode"
	if q.attachFlags&bpfFAllowMulti != 0 {
		mode = "multi-mode"
	}
	if len(q.progs) == 0 {
		return fmt.Sprintf("existing=none flags=%d %s", q.attachFlags, mode)
	}
	names := make([]string, len(q.progs))
	for i, pi := range q.progs {
		names[i] = pi.describe()
	}
	return fmt.Sprintf("existing=%s flags=%d %s",
		strings.Join(names, "+"), q.attachFlags, mode)
}

// ebpfAttachHook attaches progFD to one hook without ever kicking
// a foreign program: query first, try BPF_F_ALLOW_MULTI, and only
// fall back to flags=0 (which replaces) when a fresh query proves
// the hook empty. Stale own programs must already be detached by
// the caller (ebpfDetachStaleHooks, before any attach) — if one is
// still present here (probe against a live daemon, or a failed
// stale detach) it is treated as existing and never replaced.
// Failures carry the existing programs' names + attach_flags.
func ebpfAttachHook(cgFD, progFD int, attachType uint32) error {
	q, qerr := ebpfQueryHook(cgFD, attachType)
	multiErr := ebpfAttach(cgFD, progFD, attachType, bpfFAllowMulti)
	if multiErr == nil {
		return nil
	}
	// Re-query: the describe/empty decision must reflect the hook
	// as it is now, not before the failed attempt.
	if q2, err := ebpfQueryHook(cgFD, attachType); err == nil {
		q, qerr = q2, nil
	}
	if qerr != nil {
		return fmt.Errorf("attach_multi:%v (query_failed:%w; refusing flags=0 replace blind)",
			multiErr, qerr)
	}
	if len(q.progs) > 0 {
		return fmt.Errorf("attach_multi:%w (%s)", multiErr, ebpfDescribeHook(q))
	}
	if err := ebpfAttach(cgFD, progFD, attachType, 0); err != nil {
		return fmt.Errorf("attach_multi:%v plain:%w (%s)", multiErr, err, ebpfDescribeHook(q))
	}
	logf("ebpf: ALLOW_MULTI attach failed (%v) on empty hook type=%d, attached with flags=0",
		multiErr, attachType)
	return nil
}

// ebpfHookTypes are all hooks this daemon may attach to, in
// preference order.
var ebpfHookTypes = []uint32{bpfCgroupInetEgress, bpfCgroupUDP4Sendmsg, bpfCgroupUDP6Sendmsg}

// ebpfDetachStaleHooks detaches every attached program named
// nora_ebpf on all three hooks (left behind by a crashed daemon —
// the cgroup keeps it alive after the process dies). Foreign
// programs (netd etc.) are never touched. Query failures and
// detach failures are reported separately: a query failure means
// "unknown" (caller may still try to attach), a detach failure
// means our stale prog is definitely still filtering.
func ebpfDetachStaleHooks(cgFD int) (detached int, detachErr, queryErr error) {
	for _, attachType := range ebpfHookTypes {
		q, err := ebpfQueryHook(cgFD, attachType)
		if err != nil {
			if queryErr == nil {
				queryErr = fmt.Errorf("hook=%d:%w", attachType, err)
			}
			continue
		}
		_, own, _ := ebpfClassifyHook(q)
		for _, pi := range own {
			var at bpfAttr
			at.u32(0, pi.id)
			fd, err := bpfSyscall(bpfCmdProgGetFDByID, &at)
			if err != nil {
				if detachErr == nil {
					detachErr = fmt.Errorf("hook=%d prog=%d get_fd:%w", attachType, pi.id, err)
				}
				continue
			}
			err = ebpfDetach(cgFD, int(fd), attachType)
			unix.Close(int(fd))
			if err != nil {
				if detachErr == nil {
					detachErr = fmt.Errorf("hook=%d prog=%d:%w", attachType, pi.id, err)
				}
				continue
			}
			detached++
		}
	}
	return detached, detachErr, queryErr
}

// ebpfDetachStale detaches stale nora_ebpf programs on all hooks,
// joining the two failure kinds for simple callers.
func ebpfDetachStale(cgFD int) (int, error) {
	n, detachErr, queryErr := ebpfDetachStaleHooks(cgFD)
	if detachErr != nil {
		return n, detachErr
	}
	return n, queryErr
}

func ebpfMapUpdate(mapFD int, key []byte) error {
	var at bpfAttr
	at.u32(0, uint32(mapFD))
	at.ptr(8, unsafe.Pointer(&key[0]))
	val := byte(1)
	at.ptr(16, unsafe.Pointer(&val))
	at.u64(24, 0) // BPF_ANY
	_, err := bpfSyscall(bpfCmdMapUpdate, &at)
	return err
}

func ebpfMapDelete(mapFD int, key []byte) error {
	var at bpfAttr
	at.u32(0, uint32(mapFD))
	at.ptr(8, unsafe.Pointer(&key[0]))
	_, err := bpfSyscall(bpfCmdMapDelete, &at)
	return err
}

func ebpfMapLookupU64(mapFD int, key uint32) (uint64, error) {
	var at bpfAttr
	at.u32(0, uint32(mapFD))
	at.ptr(8, unsafe.Pointer(&key))
	var val uint64
	at.ptr(16, unsafe.Pointer(&val))
	if _, err := bpfSyscall(bpfCmdMapLookup, &at); err != nil {
		return 0, err
	}
	return val, nil
}

// ebpfKey4 / ebpfKey6 build LPM trie keys: prefixlen (native endian)
// + address bytes in network order, full length.
func ebpfKey4(ip netip.Addr) []byte {
	key := make([]byte, 8)
	binary.NativeEndian.PutUint32(key, 32)
	a := ip.As4()
	copy(key[4:], a[:])
	return key
}

func ebpfKey6(ip netip.Addr) []byte {
	key := make([]byte, 20)
	binary.NativeEndian.PutUint32(key, 128)
	a := ip.As16()
	copy(key[4:], a[:])
	return key
}

// ---- real backend ----

// ebpfBackend is the seam the manager syncs against; tests use a fake.
type ebpfBackend interface {
	update(family int, ip netip.Addr) error
	remove(family int, ip netip.Addr) error
	counters() (drop4, drop6 uint64, err error)
	detachAndClose() error
	hookName() string // ebpfHookCgroupSKB or ebpfHookSockAddr
}

type ebpfReal struct {
	cgFD, map4FD, map6FD, counterFD int
	progFD                          int // cgroup_skb egress program
	prog4FD, prog6FD                int // sock_addr sendmsg programs
	tcProgFD                        int // tc clsact program (fix54r17)
	tcIfaces                        map[int]bool
	hook                            string
	attached                        bool
}

func (e *ebpfReal) hookName() string {
	if e.hook == "" {
		return ebpfHookNone
	}
	return e.hook
}

func (e *ebpfReal) closeAll() {
	for _, fd := range []int{e.progFD, e.prog4FD, e.prog6FD, e.tcProgFD,
		e.map4FD, e.map6FD, e.counterFD, e.cgFD} {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	e.progFD, e.prog4FD, e.prog6FD, e.tcProgFD = -1, -1, -1, -1
	e.map4FD, e.map6FD, e.counterFD, e.cgFD = -1, -1, -1, -1
}

// ebpfLoad creates the maps, then attaches the cgroup_skb egress
// program; if that cannot load/attach (e.g. a foreign single-mode
// program already on egress — ALLOW_MULTI refused, flags=0 replace
// refused by us), it falls back to the two sock_addr UDP sendmsg
// programs sharing the same maps. With cleanupStale it first
// detaches stale nora_ebpf programs on ALL hooks, before any
// attach: a detach failure aborts the load (our stale prog is
// still filtering with a stale map — stacking a second hook over
// it would be worse than failing over), a query failure only logs
// (unknown, attach may still work). Probe passes cleanupStale=false
// so a live daemon's program is never detached; the probe's own
// programs are detached by detachAndClose on whichever hook won.
// The combined failure reads e.g.:
//
//	attach_multi:operation not permitted (existing=netd_egress(type=8,tag=..) flags=0 single-mode); sendmsg:udp4:attach_multi:... (existing=.. flags=0 single-mode)
//
// fix54r18: per-hook results of the last ebpfLoad, for
// --ebpf-probe output. Previously the combined error put egress
// and sendmsg first and the 900-char sanitize cut the tc result
// off the end, so why_ebpf never mentioned tc at all.
var ebpfLastHookResults []string

func ebpfRecordHook(hook string, err error) {
	if err == nil {
		ebpfLastHookResults = append(ebpfLastHookResults, "hook:"+hook+"=ok")
		logf("ebpf: hook %s ok", hook)
	} else {
		ebpfLastHookResults = append(ebpfLastHookResults,
			"hook:"+hook+"=fail:"+ebpfSanitize(err.Error(), 600))
		logf("ebpf: hook %s fail: %v", hook, err)
	}
}

func ebpfLoad(cleanupStale bool) (*ebpfReal, error) {
	ebpfLastHookResults = nil
	e := &ebpfReal{cgFD: -1, map4FD: -1, map6FD: -1, counterFD: -1,
		progFD: -1, prog4FD: -1, prog6FD: -1, tcProgFD: -1, tcIfaces: map[int]bool{}}
	fail := func(step string, err error) (*ebpfReal, error) {
		for _, h := range []string{"egress", "sendmsg", "tc"} {
			ebpfRecordHook(h, fmt.Errorf("setup %s:%w", step, err))
		}
		e.closeAll()
		return nil, fmt.Errorf("%s:%w", step, err)
	}
	cg, err := unix.Open(ebpfCgroupPath, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return fail("open_cgroup", err)
	}
	e.cgFD = cg
	if e.map4FD, err = ebpfCreateMap(bpfMapTypeLPMTrie, 8, 1, ebpfMaxEntries, bpfFNoPrealloc, "nora_ip4"); err != nil {
		return fail("map4_create", err)
	}
	if e.map6FD, err = ebpfCreateMap(bpfMapTypeLPMTrie, 20, 1, ebpfMaxEntries, bpfFNoPrealloc, "nora_ip6"); err != nil {
		return fail("map6_create", err)
	}
	if e.counterFD, err = ebpfCreateMap(bpfMapTypeArray, 4, 8, ebpfCounterEntries, 0, "nora_cnt"); err != nil {
		return fail("counter_create", err)
	}
	if cleanupStale {
		n, detachErr, queryErr := ebpfDetachStaleHooks(e.cgFD)
		if queryErr != nil {
			logf("ebpf: stale-prog query failed (%v) — attaching anyway", queryErr)
		}
		if n > 0 {
			logf("ebpf: detached %d stale %s program(s) from a previous daemon", n, ebpfProgName)
		}
		if detachErr != nil {
			return fail("stale_detach", detachErr)
		}
	}

	// Preferred hook: cgroup_skb egress.
	var egressErr error
	e.progFD, err = ebpfLoadProg(buildEbpfProgram(e.map4FD, e.map6FD, e.counterFD),
		bpfProgTypeCgroupSKB, bpfCgroupInetEgress)
	if err != nil {
		egressErr = fmt.Errorf("prog_load:%w", err)
	} else if err := ebpfAttachHook(e.cgFD, e.progFD, bpfCgroupInetEgress); err != nil {
		egressErr = err
	} else {
		ebpfRecordHook("egress", nil)
		e.hook = ebpfHookCgroupSKB
		e.attached = true
		return e, nil
	}
	ebpfRecordHook("egress", egressErr)
	if e.progFD >= 0 {
		unix.Close(e.progFD)
		e.progFD = -1
	}
	logf("ebpf: egress hook unavailable (%v) — trying sock_addr UDP sendmsg hook", egressErr)

	// Fallback hook: sock_addr UDP sendmsg, one program per family.
	// Both must attach; a half-attached pair is rolled back so the
	// state never claims coverage it does not have. If the
	// verifier rejects get_current_uid_gid here, prog_load fails
	// and the whole route fails — no uid-less variant (it would
	// drop the proxy core's own UDP/443).
	sendmsgErr := func() error {
		var err error
		e.prog4FD, err = ebpfLoadProg(buildEbpfSendmsgProgram(4, e.map4FD, e.counterFD),
			bpfProgTypeCgroupSockAddr, bpfCgroupUDP4Sendmsg)
		if err != nil {
			return fmt.Errorf("sendmsg:prog_load4:%w", err)
		}
		if err := ebpfAttachHook(e.cgFD, e.prog4FD, bpfCgroupUDP4Sendmsg); err != nil {
			return fmt.Errorf("sendmsg:udp4:%w", err)
		}
		e.prog6FD, err = ebpfLoadProg(buildEbpfSendmsgProgram(6, e.map6FD, e.counterFD),
			bpfProgTypeCgroupSockAddr, bpfCgroupUDP6Sendmsg)
		if err == nil {
			err = ebpfAttachHook(e.cgFD, e.prog6FD, bpfCgroupUDP6Sendmsg)
		}
		if err != nil {
			step := "udp6"
			if e.prog6FD < 0 {
				step = "prog_load6"
			}
			if derr := ebpfDetach(e.cgFD, e.prog4FD, bpfCgroupUDP4Sendmsg); derr != nil {
				err = fmt.Errorf("%w (udp4_rollback_detach_failed:%v)", err, derr)
			} else {
				err = fmt.Errorf("%w (udp4_rolled_back)", err)
			}
			return fmt.Errorf("sendmsg:%s:%w", step, err)
		}
		return nil
	}()
	ebpfRecordHook("sendmsg", sendmsgErr)
	if sendmsgErr == nil {
		e.hook = ebpfHookSockAddr
		e.attached = true
		return e, nil
	}
	// fix54r17: third hook — tc clsact egress, coexists with the
	// system cgroup programs (different hook family).
	logf("ebpf: sendmsg hook unavailable (%v) — trying tc clsact egress", sendmsgErr)
	for _, fd := range []int{e.prog4FD, e.prog6FD} {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	e.prog4FD, e.prog6FD = -1, -1
	e.tcProgFD, err = ebpfLoadProg(buildEbpfTCProgram(e.map4FD, e.map6FD, e.counterFD),
		bpfProgTypeSchedCLS, 0)
	if err != nil {
		ebpfRecordHook("tc", fmt.Errorf("prog_load:%w", err))
		e.closeAll()
		return nil, fmt.Errorf("tc:prog_load:%w; egress:%v; %v", err, egressErr, sendmsgErr)
	}
	names, tcErr := e.tcReconcile()
	if len(names) == 0 {
		ebpfRecordHook("tc", fmt.Errorf("attach:%v", tcErr))
		e.closeAll()
		return nil, fmt.Errorf("tc:attach:%v; egress:%v; %v", tcErr, egressErr, sendmsgErr)
	}
	ebpfRecordHook("tc", nil)
	if tcErr != nil {
		logf("ebpf: tc partial attach (%v), attached on %v", tcErr, names)
	}
	e.hook = ebpfHookTC
	e.attached = true
	return e, nil
}

func (e *ebpfReal) update(family int, ip netip.Addr) error {
	if family == 4 {
		return ebpfMapUpdate(e.map4FD, ebpfKey4(ip))
	}
	return ebpfMapUpdate(e.map6FD, ebpfKey6(ip))
}

func (e *ebpfReal) remove(family int, ip netip.Addr) error {
	if family == 4 {
		return ebpfMapDelete(e.map4FD, ebpfKey4(ip))
	}
	return ebpfMapDelete(e.map6FD, ebpfKey6(ip))
}

func (e *ebpfReal) counters() (uint64, uint64, error) {
	d4, err := ebpfMapLookupU64(e.counterFD, 0)
	if err != nil {
		return 0, 0, err
	}
	d6, err := ebpfMapLookupU64(e.counterFD, 1)
	return d4, d6, err
}

// detachAndClose detaches whichever hook is attached (egress, or
// both sendmsg programs) before closing fds — fd close alone does
// not detach a cgroup program.
func (e *ebpfReal) detachAndClose() error {
	var firstErr error
	note := func(err error) {
		if firstErr == nil && err != nil {
			firstErr = err
		}
	}
	if e.attached {
		switch e.hook {
		case ebpfHookTC:
			note(e.tcDetachAll())
		case ebpfHookSockAddr:
			note(ebpfDetach(e.cgFD, e.prog4FD, bpfCgroupUDP4Sendmsg))
			note(ebpfDetach(e.cgFD, e.prog6FD, bpfCgroupUDP6Sendmsg))
		default:
			note(ebpfDetach(e.cgFD, e.progFD, bpfCgroupInetEgress))
		}
		e.attached = false
	}
	e.closeAll()
	return firstErr
}

// ---- list parsing / validation ----

// ebpfBogusPrefixes mirrors ipblock/store.go bogusPrefixes (which
// mirrors the script's ipblk_is_bogus_ip / net_filter): unspecified,
// loopback, private, link-local, multicast, CGNAT, TEST-NET,
// 198.18/15 fake-ip, ULA, NAT64, discard, documentation. The list
// builder already strips these; the daemon re-checks so a corrupt or
// hand-edited ipblock.list can never blackhole LAN/local traffic.
var ebpfBogusPrefixes = mustEbpfPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.2.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4",
	"::/16", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
	"2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8",
)

func mustEbpfPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func ebpfIsBogus(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() {
		return true
	}
	for _, p := range ebpfBogusPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// parseEbpfList parses ipblock.list ("4\t<ip>" / "6\t<ip>" lines,
// '#' header). Invalid, family-mismatched, zoned or bogus entries are
// skipped and counted. Each family is deduped, sorted and capped at
// ebpfMaxEntries (truncated reports the cap biting).
func parseEbpfList(body string) (want4, want6 map[netip.Addr]bool, invalid int, truncated bool) {
	want4 = map[netip.Addr]bool{}
	want6 = map[netip.Addr]bool{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fam, ipStr, ok := strings.Cut(line, "\t")
		if !ok {
			invalid++
			continue
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
		if err != nil || ip.Zone() != "" {
			invalid++
			continue
		}
		ip = ip.Unmap()
		switch strings.TrimSpace(fam) {
		case "4":
			if !ip.Is4() || ebpfIsBogus(ip) {
				invalid++
				continue
			}
			want4[ip] = true
		case "6":
			if !ip.Is6() || ebpfIsBogus(ip) {
				invalid++
				continue
			}
			want6[ip] = true
		default:
			invalid++
		}
	}
	want4, truncated = capEbpfSet(want4, truncated)
	want6, truncated = capEbpfSet(want6, truncated)
	return want4, want6, invalid, truncated
}

func capEbpfSet(set map[netip.Addr]bool, truncated bool) (map[netip.Addr]bool, bool) {
	if len(set) <= ebpfMaxEntries {
		return set, truncated
	}
	ips := sortedAddrs(set)
	out := make(map[netip.Addr]bool, ebpfMaxEntries)
	for _, ip := range ips[:ebpfMaxEntries] {
		out[ip] = true
	}
	return out, true
}

func sortedAddrs(set map[netip.Addr]bool) []netip.Addr {
	out := make([]netip.Addr, 0, len(set))
	for ip := range set {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

// ebpfDiff returns sorted add/delete lists turning cur into want.
func ebpfDiff(cur, want map[netip.Addr]bool) (add, del []netip.Addr) {
	for ip := range want {
		if !cur[ip] {
			add = append(add, ip)
		}
	}
	for ip := range cur {
		if !want[ip] {
			del = append(del, ip)
		}
	}
	sort.Slice(add, func(i, j int) bool { return add[i].Compare(add[j]) < 0 })
	sort.Slice(del, func(i, j int) bool { return del[i].Compare(del[j]) < 0 })
	return add, del
}

// readEbpfBackend reads the backend= line of ipblk.backend (first
// match wins, mirroring the script's grep -m1). Missing file or key
// yields "" (backend off).
func readEbpfBackend(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, ebpfBackendFile))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if v, ok := strings.CutPrefix(line, "backend="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// ebpfWantOn is the single decision: eBPF backend runs only when the
// script selected it AND IPBLK_MODE=2 (mode 2 = parse Initial + IP
// block). Anything else detaches.
func ebpfWantOn(backend string, ipblkMode int) bool {
	return backend == "ebpf" && ipblkMode == 2
}

// ---- manager: slowTick sync + state file ----

type ebpfManager struct {
	be        ebpfBackend
	cur4      map[netip.Addr]bool
	cur6      map[netip.Addr]bool
	drop4     uint64
	drop6     uint64
	truncated bool
	lastErr   string // for log throttling (log only on change)
	loadFn    func() (ebpfBackend, error)
}

func newEbpfManager() *ebpfManager {
	return &ebpfManager{
		cur4:   map[netip.Addr]bool{},
		cur6:   map[netip.Addr]bool{},
		loadFn: func() (ebpfBackend, error) { return ebpfLoad(true) },
	}
}

// sync reconciles the eBPF backend with backend file + IPBLK_MODE +
// ipblock.list, then writes ipblk.ebpf.state. Called from slowTick
// (15s) and once at startup. Maintenance goroutine only.
func (m *ebpfManager) sync(dir string, ipblkMode int) {
	backend := readEbpfBackend(dir)
	wantOn := ebpfWantOn(backend, ipblkMode)
	errStr := ""

	if wantOn && m.be == nil {
		be, err := m.loadFn()
		if err != nil {
			errStr = "load:" + err.Error()
		} else {
			m.be = be
			m.cur4 = map[netip.Addr]bool{}
			m.cur6 = map[netip.Addr]bool{}
			m.drop4, m.drop6 = 0, 0
			logf("ebpf: attached to %s hook=%s (backend=ebpf mode=2)", ebpfCgroupPath, be.hookName())
		}
	}
	if !wantOn && m.be != nil {
		m.refreshCounters()
		if err := m.be.detachAndClose(); err != nil {
			errStr = "detach:" + err.Error()
		} else {
			logf("ebpf: detached (backend=%q mode=%d)", backend, ipblkMode)
		}
		m.be = nil
		m.cur4 = map[netip.Addr]bool{}
		m.cur6 = map[netip.Addr]bool{}
		m.truncated = false
	}
	if wantOn && m.be != nil {
		if r, ok := m.be.(*ebpfReal); ok && r.hook == ebpfHookTC {
			if _, err := r.tcReconcile(); err != nil {
				logf("ebpf: tc reconcile: %v", err)
			}
		}
		if err := m.syncList(dir); err != "" {
			errStr = err
		}
		m.refreshCounters()
	}

	if errStr != m.lastErr {
		if errStr != "" {
			logf("ebpf: %s", errStr)
		}
		m.lastErr = errStr
	}
	m.writeState(dir, errStr)
}

// syncList diffs ipblock.list into the maps: adds first, then
// deletes, so a refresh never opens a window where everything is
// allowed. At map capacity some adds can only succeed after deletes
// free slots, so failed adds are retried once after the delete phase.
// An unreadable list keeps the current maps untouched (builder writes
// atomically; a missing file mid-refresh must not clear blocking).
func (m *ebpfManager) syncList(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, ebpfListFile))
	if err != nil {
		return "list_read:" + err.Error()
	}
	want4, want6, invalid, truncated := parseEbpfList(string(b))
	m.truncated = truncated
	var firstErr string
	note := func(e error) {
		if firstErr == "" && e != nil {
			firstErr = "map_sync:" + e.Error()
		}
	}
	apply := func(family int, cur, want map[netip.Addr]bool) {
		add, del := ebpfDiff(cur, want)
		var failed []netip.Addr
		for _, ip := range add {
			if err := m.be.update(family, ip); err != nil {
				failed = append(failed, ip)
			} else {
				cur[ip] = true
			}
		}
		for _, ip := range del {
			if err := m.be.remove(family, ip); err != nil && err != unix.ENOENT {
				note(err) // keep in cur; retry next tick
			} else {
				delete(cur, ip)
			}
		}
		for _, ip := range failed { // retry after deletes freed slots
			if err := m.be.update(family, ip); err != nil {
				note(err)
			} else {
				cur[ip] = true
			}
		}
	}
	apply(4, m.cur4, want4)
	apply(6, m.cur6, want6)
	if invalid > 0 && firstErr == "" {
		firstErr = fmt.Sprintf("list_invalid:%d", invalid)
	}
	return firstErr
}

func (m *ebpfManager) refreshCounters() {
	if m.be == nil {
		return
	}
	if d4, d6, err := m.be.counters(); err == nil {
		m.drop4, m.drop6 = d4, d6
	}
}

// shutdown detaches on daemon exit (explicit: closing fds alone would
// leave the program attached to the cgroup). Writes a final state.
func (m *ebpfManager) shutdown(dir string) {
	if m.be == nil {
		return
	}
	m.refreshCounters()
	errStr := ""
	if err := m.be.detachAndClose(); err != nil {
		errStr = "detach:" + err.Error()
		logf("ebpf: shutdown detach failed: %v (stale prog will be cleaned on next load or --ebpf-detach)", err)
	}
	m.be = nil
	m.cur4 = map[netip.Addr]bool{}
	m.cur6 = map[netip.Addr]bool{}
	m.writeState(dir, errStr)
}

func (m *ebpfManager) renderState(errStr string) string {
	attached := 0
	hook := ebpfHookNone
	if m.be != nil {
		attached = 1
		hook = m.be.hookName()
	}
	return fmt.Sprintf("applied4=%d\napplied6=%d\napplied_total=%d\ndrop4=%d\ndrop6=%d\nattached=%d\nhook=%s\ntruncated=%d\nerror=%s\nupdated=%d\n",
		len(m.cur4), len(m.cur6), len(m.cur4)+len(m.cur6),
		m.drop4, m.drop6, attached, hook, boolInt(m.truncated),
		ebpfSanitize(errStr, 600), time.Now().Unix())
}

func (m *ebpfManager) writeState(dir, errStr string) {
	path := filepath.Join(dir, ebpfStateFile)
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, []byte(m.renderState(errStr)), 0644); err == nil {
		_ = os.Rename(tmp, path)
	}
}

// ebpfSanitize flattens a string for key=value / one-line output:
// whitespace and '=' become '_', length capped.
func ebpfSanitize(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '=' {
			return '_'
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

// ---- daemon wiring ----

// ebpfSync is called from slowTick and once at startup. The manager
// is created lazily so test daemons need no wiring.
func (d *daemon) ebpfSync(dir string, cfg Config) {
	if d.ebpf == nil {
		d.ebpf = newEbpfManager()
	}
	d.ebpf.sync(dir, cfg.IPBLKMode)
}

func (d *daemon) ebpfShutdown(dir string) {
	if d.ebpf != nil {
		d.ebpf.shutdown(dir)
	}
}

// ---- subcommands (pure: no pidfile/log/version gate) ----

// ebpfProbeCmd (--ebpf-probe): same load path as the daemon
// (egress first, sock_addr sendmsg fallback), then detach
// everything it attached — including both sendmsg programs —
// before printing. Prints "ok" and exits 0, or "fail:<reason>"
// (existing prog names + attach_flags included) and exits 1.
// Never cleans up stale programs (a live daemon's program must
// survive a probe; if it blocks both hooks single-mode, the
// probe fails honestly instead of kicking it).
func ebpfProbeCmd() int {
	loggingOn.Store(false) // fix54r11: probe 是纯子命令，logf 日志行混进 stdout/stderr 曾抢走结论行
	be, err := ebpfLoad(false)
	for _, line := range ebpfLastHookResults {
		fmt.Println(line)
	}
	if err != nil {
		fmt.Printf("fail:%s\n", ebpfSanitize(err.Error(), 2000))
		return 1
	}
	if err := be.detachAndClose(); err != nil {
		fmt.Printf("fail:detach:%s\n", ebpfSanitize(err.Error(), 900))
		return 1
	}
	fmt.Println("ok")
	return 0
}

// ebpfDetachCmd (--ebpf-detach): detach any nora_ebpf program left
// on any of the three hooks (egress + UDP4/UDP6 sendmsg; crash
// recovery for the script side). Prints "ok detached=N" /
// "fail:<reason>".
func ebpfDetachCmd() int {
	cg, err := unix.Open(ebpfCgroupPath, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		fmt.Printf("fail:open_cgroup:%s\n", ebpfSanitize(err.Error(), 900))
		return 1
	}
	defer unix.Close(cg)
	n, err := ebpfDetachStale(cg)
	n += ebpfDetachStaleTC()
	if err != nil {
		fmt.Printf("fail:query:%s\n", ebpfSanitize(err.Error(), 900))
		return 1
	}
	fmt.Printf("ok detached=%d\n", n)
	return 0
}
