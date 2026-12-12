package main

// fix54r17: tc clsact egress fallback hook. The user's device has
// both cgroup hooks (cgroup_skb egress, sock_addr sendmsg) occupied
// single-mode by system programs; tc clsact is a different hook
// family and coexists with them naturally — nothing is kicked.
// One SCHED_CLS program (same LPM tries/counter/mark exemption as
// the cgroup_skb program) is attached as a direct-action bpf filter
// on the clsact egress of every up non-loopback interface
// (wlan0/rmnet*/eth*/ap*...), reconciled on every manager sync so
// interface add/remove (Wi-Fi <-> mobile data, hotspot) is followed
// within one slowTick. Attach/detach is hand-written rtnetlink
// (RTM_NEWQDISC clsact + RTM_NEWTFILTER kind=bpf), no tc command.
//
// Return codes: allow MUST be TC_ACT_PIPE=3 (continue to next
// filter), NOT TC_ACT_OK=0 — OK terminates tc classification and
// skips later filters (fix54r20: prio-1 OK starved BoxProxy tc
// filters, proxy broke with drop=0). Drop is TC_ACT_SHOT=2. Packet head: on raw-IP interfaces (rmnet)
// skb starts at the IP header; on Ethernet-like (wlan0) it starts
// at L2. The program loads 64 bytes at offset 0, checks the IP
// version nibble, and if that fails reloads at offset 14
// (Ethernet header) and checks again — fail-open if neither looks
// like IP. VLAN-tagged frames fail open (SNI/QUIC fallback).
//
// Verifier audit (SCHED_CLS): helpers map_lookup_elem (#1) and
// skb_load_bytes (#26) are in the tc allowlist; the only ctx access
// is the 4-byte skb->mark read at offset 8 (allowed for tc).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	bpfProgTypeSchedCLS = 3 // BPF_PROG_TYPE_SCHED_CLS
	ebpfHookTC          = "tc_clsact"
	tcActPipe           = 3 // continue classification (coexist)
	tcActShot           = 2
	// rtnetlink
	rtmNewQdisc         = 36
	rtmDelQdisc         = 37
	rtmNewTfilter       = 44
	rtmDelTfilter       = 45
	nlmFRequest         = 0x0001
	nlmFAck             = 0x0004
	nlmFCreate          = 0x0400
	nlmFExcl            = 0x0200
	nlmFReplace         = 0x0100
	tcHClsact           = 0xFFFFFFF1 // TC_H_CLSACT parent
	tcHEgress           = 0xFFFFFFF3 // TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_EGRESS)
	tcaKind             = 1
	tcaOptions          = 2
	tcaBpfFD            = 6 // TCA_BPF_FD (in TCA_OPTIONS nest)
	tcaBpfName          = 7 // TCA_BPF_NAME (fix54r19: was 8, off by one -> EINVAL)
	tcaBpfFlags         = 8 // TCA_BPF_FLAGS (fix54r19: was 9)
	tcaBpfFlagActDirect = 1
	tcFilterPrio        = 40000 // low precedence: existing/Box filters first
	tcFilterHandle      = 0x4e520001
)

// buildEbpfTCProgram: same logic as buildEbpfProgram, TC return
// codes, L2-or-IP head handling. Stack layout identical.
func buildEbpfTCProgram(map4FD, map6FD, counterFD int) []bpfInsn {
	a := newAsm()
	a.emit(opMov64Reg, 6, 1, 0, 0)
	a.emit(opLDXW, 1, 6, ebpfSkbMarkOffset, 0)
	a.emit(opAnd64Imm, 1, 0, 0, EbpfExemptMark)
	a.jump(opJEQ64, 1, EbpfExemptMark, "allow")
	// load head at offset 0; version 4/6 => parse; else try 14.
	a.emit(opMov64Imm, 9, 0, 0, 0) // r9 = tried-eth flag
	a.label("load")
	a.emit(opMov64Reg, 1, 6, 0, 0)
	a.emit(opMov64Reg, 2, 9, 0, 0) // offset = r9 (0 or 14)
	a.emit(opMov64Reg, 3, 10, 0, 0)
	a.emit(opAdd64Imm, 3, 0, 0, -64)
	a.emit(opMov64Imm, 4, 0, 0, 64)
	a.emit(opCall, 0, 0, 0, ebpfHelperSKBLoadBytes)
	a.jump(opJNE64, 0, 0, "maybe_eth")
	a.emit(opLDXB, 1, 10, -64, 0)
	a.emit(opMov64Reg, 2, 1, 0, 0)
	a.emit(opRsh64Imm, 2, 0, 0, 4)
	a.jump(opJEQ64, 2, 4, "v4")
	a.jump(opJEQ64, 2, 6, "v6")
	a.label("maybe_eth")
	a.jump(opJNE64, 9, 0, "allow") // already tried ethernet
	a.emit(opMov64Imm, 9, 0, 0, 14)
	a.jump(opJA, 0, 0, "load")

	a.label("v4")
	a.emit(opLDXB, 1, 10, -64+9, 0)
	a.jump(opJNE64, 1, 17, "allow")
	a.emit(opLDXB, 1, 10, -64, 0)
	a.emit(opAnd64Imm, 1, 0, 0, 0x0f)
	a.jump(opJNE64, 1, 5, "allow")
	a.emit(opLDXH, 7, 10, -64+6, 0)
	a.emit(opEnd16BE, 7, 0, 0, 16)
	a.emit(opAnd64Imm, 7, 0, 0, 0x1fff)
	a.emit(opSTW, 10, 0, -96, 32)
	a.emit(opLDXW, 1, 10, -64+16, 0)
	a.emit(opSTXW, 10, 1, -92, 0)
	a.ldMapFD(1, map4FD)
	a.emit(opMov64Reg, 2, 10, 0, 0)
	a.emit(opAdd64Imm, 2, 0, 0, -96)
	a.emit(opCall, 0, 0, 0, ebpfHelperMapLookup)
	a.jump(opJEQ64, 0, 0, "allow")
	a.jump(opJNE64, 7, 0, "drop4")
	a.emit(opLDXH, 1, 10, -64+22, 0)
	a.emit(opEnd16BE, 1, 0, 0, 16)
	a.jump(opJNE64, 1, 443, "allow")
	a.label("drop4")
	a.emit(opMov64Imm, 8, 0, 0, 0)
	a.jump(opJA, 0, 0, "count")

	a.label("v6")
	a.emit(opLDXB, 1, 10, -64+6, 0)
	a.jump(opJNE64, 1, 17, "allow")
	a.emit(opSTW, 10, 0, -88, 128)
	for i := 0; i < 4; i++ {
		a.emit(opLDXW, 1, 10, int16(-64+24+4*i), 0)
		a.emit(opSTXW, 10, 1, int16(-84+4*i), 0)
	}
	a.ldMapFD(1, map6FD)
	a.emit(opMov64Reg, 2, 10, 0, 0)
	a.emit(opAdd64Imm, 2, 0, 0, -88)
	a.emit(opCall, 0, 0, 0, ebpfHelperMapLookup)
	a.jump(opJEQ64, 0, 0, "allow")
	a.emit(opLDXH, 1, 10, -64+42, 0)
	a.emit(opEnd16BE, 1, 0, 0, 16)
	a.jump(opJNE64, 1, 443, "allow")
	a.emit(opMov64Imm, 8, 0, 0, 1)

	a.label("count")
	a.emit(opSTXW, 10, 8, -96, 0)
	a.ldMapFD(1, counterFD)
	a.emit(opMov64Reg, 2, 10, 0, 0)
	a.emit(opAdd64Imm, 2, 0, 0, -96)
	a.emit(opCall, 0, 0, 0, ebpfHelperMapLookup)
	a.jump(opJEQ64, 0, 0, "drop")
	a.emit(opMov64Imm, 1, 0, 0, 1)
	a.emit(opSTXDWXadd, 0, 1, 0, 0)
	a.label("drop")
	a.emit(opMov64Imm, 0, 0, 0, tcActShot)
	a.emit(opExit, 0, 0, 0, 0)
	a.label("allow")
	a.emit(opMov64Imm, 0, 0, 0, tcActPipe)
	a.emit(opExit, 0, 0, 0, 0)
	return a.build()
}

// ---- rtnetlink plumbing ----

type nlMsg struct {
	buf []byte
}

func nlAlign(n int) int { return (n + 3) &^ 3 }

func newNlMsg(msgType, flags uint16, seq uint32) *nlMsg {
	m := &nlMsg{buf: make([]byte, 16)}
	binary.NativeEndian.PutUint16(m.buf[4:6], msgType)
	binary.NativeEndian.PutUint16(m.buf[6:8], flags)
	binary.NativeEndian.PutUint32(m.buf[8:12], seq)
	return m
}

func (m *nlMsg) bytes() []byte {
	binary.NativeEndian.PutUint32(m.buf[0:4], uint32(len(m.buf)))
	return m.buf
}

func (m *nlMsg) put(b []byte) {
	m.buf = append(m.buf, b...)
	for len(m.buf)%4 != 0 {
		m.buf = append(m.buf, 0)
	}
}

// tcmsg: family u8, pad u8, pad2 u16, ifindex i32, handle u32,
// parent u32, info u32 (20 bytes).
func (m *nlMsg) tcmsg(ifindex int, handle, parent, info uint32) {
	b := make([]byte, 20)
	binary.NativeEndian.PutUint32(b[4:8], uint32(int32(ifindex)))
	binary.NativeEndian.PutUint32(b[8:12], handle)
	binary.NativeEndian.PutUint32(b[12:16], parent)
	binary.NativeEndian.PutUint32(b[16:20], info)
	m.put(b)
}

func (m *nlMsg) attr(attrType uint16, payload []byte) {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint16(b[0:2], uint16(4+len(payload)))
	binary.NativeEndian.PutUint16(b[2:4], attrType)
	m.put(append(b, payload...))
}

func (m *nlMsg) attrStr(attrType uint16, s string) {
	m.attr(attrType, append([]byte(s), 0))
}

func (m *nlMsg) attrU32(attrType uint16, v uint32) {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, v)
	m.attr(attrType, b)
}

// attrNestStart returns offset to patch length later.
func (m *nlMsg) attrNestStart(attrType uint16) int {
	off := len(m.buf)
	b := make([]byte, 4)
	binary.NativeEndian.PutUint16(b[2:4], attrType|0x8000) // NLA_F_NESTED
	m.put(b)
	return off
}

func (m *nlMsg) attrNestEnd(off int) {
	binary.NativeEndian.PutUint16(m.buf[off:off+2], uint16(len(m.buf)-off))
}

// buildTCQdiscMsg: RTM_NEWQDISC clsact on ifindex.
func buildTCQdiscMsg(ifindex int, seq uint32, del bool) []byte {
	typ := uint16(rtmNewQdisc)
	flags := uint16(nlmFRequest | nlmFAck | nlmFCreate | nlmFExcl)
	if del {
		typ = rtmDelQdisc
		flags = nlmFRequest | nlmFAck
	}
	m := newNlMsg(typ, flags, seq)
	m.tcmsg(ifindex, 0xFFFF0000, tcHClsact, 0)
	m.attrStr(tcaKind, "clsact")
	return m.bytes()
}

// buildTCFilterMsg: RTM_NEWTFILTER egress bpf direct-action.
func buildTCFilterMsg(ifindex, progFD int, seq uint32, del bool) []byte {
	typ := uint16(rtmNewTfilter)
	flags := uint16(nlmFRequest | nlmFAck | nlmFCreate | nlmFReplace)
	if del {
		typ = rtmDelTfilter
		flags = nlmFRequest | nlmFAck
	}
	m := newNlMsg(typ, flags, seq)
	// info = priority<<16 | protocol(ETH_P_ALL=0x0003, network order in low half)
	info := uint32(tcFilterPrio)<<16 | 0x0300
	m.tcmsg(ifindex, tcFilterHandle, tcHEgress, info)
	m.attrStr(tcaKind, "bpf")
	nest := m.attrNestStart(tcaOptions)
	m.attrU32(tcaBpfFD, uint32(progFD))
	m.attrStr(tcaBpfName, ebpfProgName)
	m.attrU32(tcaBpfFlags, tcaBpfFlagActDirect)
	m.attrNestEnd(nest)
	return m.bytes()
}

var tcSeq uint32 = 0x4e520000

// parseNlMsgError extracts errno + extack message (NLMSGERR_ATTR_MSG=1)
// from an NLMSG_ERROR payload. Layout: nlmsghdr(16) + int error +
// original nlmsghdr(16, possibly capped) + attrs when NLM_F_ACK_TLVS.
func parseNlMsgError(buf []byte) error {
	if len(buf) < 20 {
		return fmt.Errorf("short nlmsg_error")
	}
	code := int32(binary.NativeEndian.Uint32(buf[16:20]))
	if code == 0 {
		return nil
	}
	errno := syscall.Errno(-code)
	flags := binary.NativeEndian.Uint16(buf[6:8])
	const nlmFAckTlvs = 0x0200
	const nlmFCapped = 0x0100
	if flags&nlmFAckTlvs == 0 || len(buf) < 36 {
		return errno
	}
	off := 36 // 16 hdr + 4 error + 16 orig hdr
	if flags&nlmFCapped == 0 {
		origLen := int(binary.NativeEndian.Uint32(buf[20:24]))
		if origLen > 16 {
			off = 20 + origLen
		}
	}
	for off+4 <= len(buf) {
		alen := int(binary.NativeEndian.Uint16(buf[off : off+2]))
		atype := binary.NativeEndian.Uint16(buf[off+2:off+4]) & 0x3fff
		if alen < 4 || off+alen > len(buf) {
			break
		}
		if atype == 1 { // NLMSGERR_ATTR_MSG
			msg := strings.TrimRight(string(buf[off+4:off+alen]), "\x00")
			if msg != "" {
				return fmt.Errorf("%w (%s)", errno, msg)
			}
		}
		off += nlAlign(alen)
	}
	return errno
}

func tcNetlinkSend(msg []byte) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	// NETLINK_EXT_ACK=11, SOL_NETLINK=270: ask kernel for extack text.
	_ = unix.SetsockoptInt(fd, 270, 11, 1)
	tv := unix.Timeval{Sec: 3}
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return err
		}
		if n < 16 {
			continue
		}
		typ := binary.NativeEndian.Uint16(buf[4:6])
		if typ == 2 { // NLMSG_ERROR
			return parseNlMsgError(buf[:n])
		}
		if typ == 3 { // NLMSG_DONE
			return nil
		}
	}
}

// tcIfaceWanted: only real uplinks. ifb/dummy/tun/lo are
// intermediate/virtual and must not carry the egress filter
// (fix54r19: ifb0 attach was the visible failure).
func tcIfaceWanted(name string) bool {
	for _, p := range []string{"wlan", "rmnet", "ccmni", "eth"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// tcInterfaces lists up real-uplink interfaces (wlan/rmnet/eth/ap…).
func tcInterfaces() ([]net.Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []net.Interface
	for _, ifi := range ifs {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if !tcIfaceWanted(ifi.Name) {
			continue
		}
		out = append(out, ifi)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// tcAttachOne ensures clsact qdisc + our filter on one interface.
// Existing clsact (EEXIST) is fine; filter replace is idempotent
// (same handle/prio/name — only ever replaces our own filter).
func tcAttachOne(ifindex, progFD int) error {
	tcSeq++
	if err := tcNetlinkSend(buildTCQdiscMsg(ifindex, tcSeq, false)); err != nil && !errors.Is(err, syscall.EEXIST) {
		return fmt.Errorf("qdisc:%w", err)
	}
	tcSeq++
	if err := tcNetlinkSend(buildTCFilterMsg(ifindex, progFD, tcSeq, false)); err != nil {
		return fmt.Errorf("filter:%w", err)
	}
	return nil
}

func tcDetachOne(ifindex int) error {
	tcSeq++
	err := tcNetlinkSend(buildTCFilterMsg(ifindex, 0, tcSeq, true))
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EINVAL) {
		return nil
	}
	return err
}

// tcReconcile attaches to all current interfaces, detaches from
// vanished ones. Returns attached names + first error.
func (e *ebpfReal) tcReconcile() ([]string, error) {
	ifs, err := tcInterfaces()
	if err != nil {
		return nil, err
	}
	want := map[int]string{}
	for _, ifi := range ifs {
		want[ifi.Index] = ifi.Name
	}
	var errs []string
	for idx, name := range want {
		if e.tcIfaces[idx] {
			continue
		}
		if err := tcAttachOne(idx, e.tcProgFD); err != nil {
			errs = append(errs, fmt.Sprintf("%s:%v", name, err))
			continue
		}
		e.tcIfaces[idx] = true
		logf("ebpf: tc clsact egress attached on %s", name)
	}
	for idx := range e.tcIfaces {
		if _, ok := want[idx]; !ok {
			_ = tcDetachOne(idx) // interface gone; best effort
			delete(e.tcIfaces, idx)
		}
	}
	names := make([]string, 0, len(e.tcIfaces))
	for idx := range e.tcIfaces {
		names = append(names, want[idx])
	}
	sort.Strings(names)
	if len(errs) > 0 {
		sort.Strings(errs)
		return names, fmt.Errorf("%s", strings.Join(errs, ";"))
	}
	if len(want) == 0 {
		return names, fmt.Errorf("no_uplink_interface")
	}
	return names, nil
}

func (e *ebpfReal) tcDetachAll() error {
	var firstErr error
	for idx := range e.tcIfaces {
		if err := tcDetachOne(idx); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(e.tcIfaces, idx)
	}
	return firstErr
}

// ebpfDetachStaleTC removes our tc filter from every interface
// (crash recovery; filter handle/name are ours by construction).
func ebpfDetachStaleTC() int {
	ifs, err := tcInterfaces()
	if err != nil {
		return 0
	}
	n := 0
	for _, ifi := range ifs {
		if err := tcDetachOne(ifi.Index); err == nil {
			n++
		}
	}
	return n
}

var _ = strings.Join
var _ = unsafe.Pointer(nil)
