package main

// fix54r4: eBPF backend tests — instruction structure, list
// parsing/validation, diff, backend/mode decision, manager sync
// against a fake backend. Real load is attempted and skipped without
// privilege (sandbox has no CAP_BPF / cgroup write).

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEbpfProgramStructure(t *testing.T) {
	insns := buildEbpfProgram(101, 102, 103)
	// Exact count: the mark-check prologue is 4 insns (mov/ldx/and/
	// jeq) where the old uid-helper prologue was 3 (mov/call/jeq32).
	if len(insns) != 74 {
		t.Fatalf("insn count %d, want 74", len(insns))
	}
	if got := len(serializeInsns(insns)); got != len(insns)*8 {
		t.Fatalf("serialized %d bytes, want %d", got, len(insns)*8)
	}
	var helpers []int32
	var mapFDs []int32
	markLoad, loadBytes := -1, -1
	dportCmps, protoCmps := 0, 0
	for i, in := range insns {
		switch in.code {
		case opJA, opJEQ64, opJNE64, opJEQ32:
			target := i + 1 + int(in.off)
			if target < 0 || target >= len(insns) {
				t.Fatalf("insn %d jump target %d out of range [0,%d)", i, target, len(insns))
			}
		case opCall:
			helpers = append(helpers, in.imm)
			// #15 bpf_get_current_uid_gid: verifier-rejected for
			// cgroup_skb — must never come back.
			if in.imm == 15 {
				t.Fatalf("insn %d calls helper 15 (get_current_uid_gid), not allowed for cgroup_skb", i)
			}
			if in.imm == ebpfHelperSKBLoadBytes {
				loadBytes = i
			}
		case opLDXW:
			// The only ctx access in the program: skb->mark.
			// Every other LDXW reads the stack (src=r10).
			if in.src() == 6 {
				if markLoad >= 0 {
					t.Fatalf("second ctx load at insn %d, want exactly one (mark)", i)
				}
				markLoad = i
				if in.dst() != 1 || in.off != ebpfSkbMarkOffset {
					t.Fatalf("ctx load insn %d = dst r%d off %d, want r1 off %d (skb->mark)",
						i, in.dst(), in.off, ebpfSkbMarkOffset)
				}
			}
		case opLDImm64:
			if in.src() != bpfPseudoMapFD {
				t.Fatalf("insn %d ld_imm64 src=%d, want PSEUDO_MAP_FD", i, in.src())
			}
			if i+1 >= len(insns) || insns[i+1] != (bpfInsn{}) {
				t.Fatalf("insn %d ld_imm64 not followed by zero slot", i)
			}
			mapFDs = append(mapFDs, in.imm)
		}
		if in.code == opJNE64 && in.imm == 443 {
			dportCmps++
		}
		if in.code == opJNE64 && in.imm == 17 {
			protoCmps++
		}
		// No ctx access other than the mark load: any load whose
		// base is r6 (ctx) must be that one LDXW; all other loads
		// are stack reads (base r10).
		if in.code == opLDXB || in.code == opLDXH || in.code == opLDXW {
			if in.src() == 6 && i != markLoad {
				t.Fatalf("insn %d loads from ctx (r6) — only skb->mark may be read", i)
			}
			if in.src() != 6 && in.src() != 10 {
				t.Fatalf("insn %d load base r%d, want r6 (mark) or r10 (stack)", i, in.src())
			}
		}
		// stack accesses stay inside the allocated frame
		if (in.code == opLDXB || in.code == opLDXH || in.code == opLDXW) && in.src() == 10 {
			if in.off < -96 || in.off >= 0 {
				t.Fatalf("insn %d stack load off %d outside [-96,0)", i, in.off)
			}
		}
		if (in.code == opSTW || in.code == opSTXW) && in.dst() == 10 {
			if in.off < -96 || in.off >= 0 {
				t.Fatalf("insn %d stack store off %d outside [-96,0)", i, in.off)
			}
		}
	}
	// Only cgroup_skb-allowed helpers, in order: skb_load_bytes
	// once, map_lookup_elem three times (v4 trie, v6 trie, counter).
	wantHelpers := []int32{ebpfHelperSKBLoadBytes,
		ebpfHelperMapLookup, ebpfHelperMapLookup, ebpfHelperMapLookup}
	if fmt.Sprint(helpers) != fmt.Sprint(wantHelpers) {
		t.Fatalf("helpers %v, want %v", helpers, wantHelpers)
	}
	if fmt.Sprint(mapFDs) != "[101 102 103]" {
		t.Fatalf("map fd placeholders %v, want [101 102 103]", mapFDs)
	}
	if markLoad < 0 || loadBytes < 0 || markLoad > loadBytes {
		t.Fatalf("mark exemption must precede packet load (mark=%d load=%d)", markLoad, loadBytes)
	}
	// Mark check is AND + JEQ against EbpfExemptMark right after
	// the load, jumping to the allow tail (r0=1; exit).
	andInsn, jeqInsn := insns[markLoad+1], insns[markLoad+2]
	if andInsn.code != opAnd64Imm || andInsn.dst() != 1 || andInsn.imm != EbpfExemptMark {
		t.Fatalf("insn after mark load = %+v, want and64 r1, %#x", andInsn, EbpfExemptMark)
	}
	if jeqInsn.code != opJEQ64 || jeqInsn.dst() != 1 || jeqInsn.imm != EbpfExemptMark {
		t.Fatalf("mark compare = %+v, want jeq64 r1, %#x", jeqInsn, EbpfExemptMark)
	}
	if target := markLoad + 2 + 1 + int(jeqInsn.off); target != len(insns)-2 {
		t.Fatalf("mark jeq target %d, want allow tail at %d", target, len(insns)-2)
	}
	if dportCmps != 2 || protoCmps != 2 {
		t.Fatalf("dport443 cmps=%d proto17 cmps=%d, want 2/2", dportCmps, protoCmps)
	}
	// tail: drop (r0=0; exit) then allow (r0=1; exit)
	tail := insns[len(insns)-4:]
	if tail[0].code != opMov64Imm || tail[0].imm != 0 || tail[1].code != opExit ||
		tail[2].code != opMov64Imm || tail[2].imm != 1 || tail[3].code != opExit {
		t.Fatalf("program tail = %+v, want drop/allow exits", tail)
	}
}

// TestEbpfABIConstants pins linux/bpf.h enum values (verified
// against the system header with offsetof/enum prints). CGROUP_SKB
// is 8, not 3 (SCHED_CLS); INET_EGRESS is 1, not 2.
func TestEbpfABIConstants(t *testing.T) {
	pins := map[string][2]int{
		"cmdMapCreate": {bpfCmdMapCreate, 0}, "cmdMapLookup": {bpfCmdMapLookup, 1},
		"cmdMapUpdate": {bpfCmdMapUpdate, 2}, "cmdMapDelete": {bpfCmdMapDelete, 3},
		"cmdProgLoad": {bpfCmdProgLoad, 5}, "cmdProgAttach": {bpfCmdProgAttach, 8},
		"cmdProgDetach": {bpfCmdProgDetach, 9}, "cmdGetFDByID": {bpfCmdProgGetFDByID, 13},
		"cmdObjInfo": {bpfCmdObjGetInfoByFD, 15}, "cmdProgQuery": {bpfCmdProgQuery, 16},
		"mapArray": {bpfMapTypeArray, 2}, "mapLPM": {bpfMapTypeLPMTrie, 11},
		"progCgroupSKB": {bpfProgTypeCgroupSKB, 8}, "egress": {bpfCgroupInetEgress, 1},
		"progSockAddr": {bpfProgTypeCgroupSockAddr, 18},
		"udp4Sendmsg":  {bpfCgroupUDP4Sendmsg, 14}, "udp6Sendmsg": {bpfCgroupUDP6Sendmsg, 15},
		"noPrealloc": {bpfFNoPrealloc, 1}, "allowMulti": {bpfFAllowMulti, 2},
		"helperLookup":    {ebpfHelperMapLookup, 1},
		"helperLoadBytes": {ebpfHelperSKBLoadBytes, 26},
		"helperUIDGID":    {ebpfHelperGetCurrentUIDGID, 15},
		// offsetof(struct bpf_sock_addr, ...)
		"sockAddrFamily": {ebpfSockAddrFamilyOffset, 0},
		"sockAddrIP4":    {ebpfSockAddrIP4Offset, 4},
		"sockAddrIP6":    {ebpfSockAddrIP6Offset, 8},
		"sockAddrPort":   {ebpfSockAddrPortOffset, 24},
		// offsetof(struct __sk_buff, mark): len/pkt_type precede it.
		"skbMarkOffset": {ebpfSkbMarkOffset, 8},
		"exemptMark":    {EbpfExemptMark, 0x4e520010},
	}
	for name, p := range pins {
		if p[0] != p[1] {
			t.Fatalf("%s=%d, want %d", name, p[0], p[1])
		}
	}
}

func TestEbpfKeys(t *testing.T) {
	k4 := ebpfKey4(netip.MustParseAddr("1.2.3.4"))
	if len(k4) != 8 || k4[4] != 1 || k4[5] != 2 || k4[6] != 3 || k4[7] != 4 {
		t.Fatalf("key4 %v", k4)
	}
	// prefixlen native-endian 32
	if k4[0] != 32 && k4[3] != 32 {
		t.Fatalf("key4 prefixlen bytes %v", k4[:4])
	}
	k6 := ebpfKey6(netip.MustParseAddr("2001:db8::1"))
	// 2001:db8 is documentation/bogus for lists, but key encoding is
	// address-agnostic; use a public one too.
	k6 = ebpfKey6(netip.MustParseAddr("2606:4700:4700::1111"))
	if len(k6) != 20 || k6[4] != 0x26 || k6[5] != 0x06 || k6[19] != 0x11 {
		t.Fatalf("key6 %v", k6)
	}
}

func TestParseEbpfList(t *testing.T) {
	body := "# ipblock list\n" +
		"4\t1.1.1.1\n4\t8.8.8.8\n4\t1.1.1.1\n" + // dedupe
		"6\t2606:4700:4700::1111\n" +
		"4\t10.0.0.1\n" + // private
		"4\t127.0.0.1\n" + // loopback
		"4\t0.0.0.0\n" + // unspecified
		"4\t169.254.1.1\n" + // link-local
		"4\t224.0.0.1\n" + // multicast
		"4\t198.18.0.5\n" + // fake-ip
		"4\t100.64.1.1\n" + // CGNAT
		"4\t192.168.1.1\n" +
		"6\t::1\n6\tfe80::1\n6\tfd00::1\n6\tff02::1\n6\t::ffff:1.2.3.4\n" +
		"6\t1.2.3.4\n" + // family mismatch
		"4\t2606:4700::1111\n" + // family mismatch
		"4\tnot-an-ip\n4\t1.2.3.4%eth0\n5\t1.2.3.4\ngarbage\n\n"
	want4, want6, invalid, truncated := parseEbpfList(body)
	if len(want4) != 2 || len(want6) != 1 {
		t.Fatalf("want4=%v want6=%v", want4, want6)
	}
	if truncated {
		t.Fatal("unexpected truncated")
	}
	if invalid != 19 {
		t.Fatalf("invalid=%d, want 19", invalid)
	}
}

func TestParseEbpfListCap(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < ebpfMaxEntries+5; i++ {
		// public-ish range 11.x (not in bogus prefixes)
		fmt.Fprintf(&sb, "4\t11.%d.%d.%d\n", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
	}
	want4, _, invalid, truncated := parseEbpfList(sb.String())
	if len(want4) != ebpfMaxEntries || !truncated || invalid != 0 {
		t.Fatalf("len=%d truncated=%v invalid=%d", len(want4), truncated, invalid)
	}
}

func TestEbpfDiff(t *testing.T) {
	cur := map[netip.Addr]bool{netip.MustParseAddr("1.1.1.1"): true, netip.MustParseAddr("8.8.8.8"): true}
	want := map[netip.Addr]bool{netip.MustParseAddr("8.8.8.8"): true, netip.MustParseAddr("9.9.9.9"): true}
	add, del := ebpfDiff(cur, want)
	if len(add) != 1 || add[0].String() != "9.9.9.9" || len(del) != 1 || del[0].String() != "1.1.1.1" {
		t.Fatalf("add=%v del=%v", add, del)
	}
}

func TestEbpfWantOnAndBackendFile(t *testing.T) {
	for _, tc := range []struct {
		backend string
		mode    int
		want    bool
	}{
		{"ebpf", 2, true}, {"ebpf", 1, false}, {"ebpf", 0, false},
		{"ipset", 2, false}, {"nft", 2, false}, {"", 2, false},
	} {
		if got := ebpfWantOn(tc.backend, tc.mode); got != tc.want {
			t.Fatalf("wantOn(%q,%d)=%v want %v", tc.backend, tc.mode, got, tc.want)
		}
	}
	dir := t.TempDir()
	if got := readEbpfBackend(dir); got != "" {
		t.Fatalf("missing backend file = %q", got)
	}
	os.WriteFile(filepath.Join(dir, ebpfBackendFile),
		[]byte("probe4=1\r\nbackend=ebpf\r\nbackend=ipset\n"), 0644)
	if got := readEbpfBackend(dir); got != "ebpf" {
		t.Fatalf("backend = %q, want ebpf (first match)", got)
	}
}

func TestConfigIPBLKMode(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config")
	if cfg := loadConfig(p); cfg.IPBLKMode != 1 {
		t.Fatalf("default IPBLKMode=%d, want 1", cfg.IPBLKMode)
	}
	os.WriteFile(p, []byte("IPBLK_MODE=2\n"), 0644)
	if cfg := loadConfig(p); cfg.IPBLKMode != 2 {
		t.Fatalf("IPBLKMode=%d, want 2", cfg.IPBLKMode)
	}
	os.WriteFile(p, []byte("IPBLK_MODE=9\n"), 0644)
	if cfg := loadConfig(p); cfg.IPBLKMode != 1 {
		t.Fatalf("out-of-range IPBLKMode=%d, want default 1 kept", cfg.IPBLKMode)
	}
}

// fakeEbpfBackend records operations in order.
type fakeEbpfBackend struct {
	ops      []string
	failOnce map[string]bool
	drop4    uint64
	drop6    uint64
	detached bool
}

func (f *fakeEbpfBackend) update(family int, ip netip.Addr) error {
	k := fmt.Sprintf("add%d:%s", family, ip)
	if f.failOnce[k] { // persistent until the test clears it
		f.ops = append(f.ops, k+"=FAIL")
		return errors.New("boom")
	}
	f.ops = append(f.ops, k)
	return nil
}
func (f *fakeEbpfBackend) remove(family int, ip netip.Addr) error {
	f.ops = append(f.ops, fmt.Sprintf("del%d:%s", family, ip))
	return nil
}
func (f *fakeEbpfBackend) counters() (uint64, uint64, error) { return f.drop4, f.drop6, nil }
func (f *fakeEbpfBackend) detachAndClose() error             { f.detached = true; return nil }
func (f *fakeEbpfBackend) hookName() string                  { return ebpfHookSockAddr }

func readEbpfState(t *testing.T, dir string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, ebpfStateFile))
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k, v, _ := strings.Cut(line, "=")
		out[k] = v
	}
	return out
}

func TestEbpfManagerSync(t *testing.T) {
	dir := t.TempDir()
	fake := &fakeEbpfBackend{drop4: 7, drop6: 3, failOnce: map[string]bool{}}
	m := newEbpfManager()
	loads := 0
	m.loadFn = func() (ebpfBackend, error) { loads++; return fake, nil }

	os.WriteFile(filepath.Join(dir, ebpfBackendFile), []byte("backend=ebpf\n"), 0644)
	os.WriteFile(filepath.Join(dir, ebpfListFile),
		[]byte("# hdr\n4\t1.1.1.1\n4\t8.8.8.8\n6\t2606:4700:4700::1111\n"), 0644)

	// mode 1: stays off, state written attached=0
	m.sync(dir, 1)
	if loads != 0 {
		t.Fatal("loaded while mode=1")
	}
	if st := readEbpfState(t, dir); st["attached"] != "0" || st["applied_total"] != "0" || st["hook"] != "none" {
		t.Fatalf("state mode1: %v", st)
	}

	// mode 2: attach + apply
	m.sync(dir, 2)
	if loads != 1 {
		t.Fatalf("loads=%d", loads)
	}
	st := readEbpfState(t, dir)
	if st["attached"] != "1" || st["hook"] != "sock_addr" || st["applied4"] != "2" || st["applied6"] != "1" ||
		st["applied_total"] != "3" || st["drop4"] != "7" || st["drop6"] != "3" || st["error"] != "" {
		t.Fatalf("state mode2: %v", st)
	}

	// refresh: one add, one delete — add must precede delete
	fake.ops = nil
	os.WriteFile(filepath.Join(dir, ebpfListFile),
		[]byte("4\t8.8.8.8\n4\t9.9.9.9\n6\t2606:4700:4700::1111\n"), 0644)
	m.sync(dir, 2)
	if len(fake.ops) != 2 || fake.ops[0] != "add4:9.9.9.9" || fake.ops[1] != "del4:1.1.1.1" {
		t.Fatalf("refresh ops %v, want add before del", fake.ops)
	}

	// list disappears: maps kept, error recorded
	os.Remove(filepath.Join(dir, ebpfListFile))
	fake.ops = nil
	m.sync(dir, 2)
	if len(fake.ops) != 0 {
		t.Fatalf("ops on missing list %v, want none", fake.ops)
	}
	if st := readEbpfState(t, dir); st["applied_total"] != "3" || !strings.HasPrefix(st["error"], "list_read:") {
		t.Fatalf("state missing list: %v", st)
	}

	// update failure: not counted applied, retried next tick
	os.WriteFile(filepath.Join(dir, ebpfListFile),
		[]byte("4\t8.8.8.8\n4\t9.9.9.9\n4\t1.0.0.1\n6\t2606:4700:4700::1111\n"), 0644)
	fake.failOnce["add4:1.0.0.1"] = true
	m.sync(dir, 2)
	if st := readEbpfState(t, dir); st["applied4"] != "2" || !strings.HasPrefix(st["error"], "map_sync:") {
		t.Fatalf("state after failed add: %v", st)
	}
	delete(fake.failOnce, "add4:1.0.0.1")
	m.sync(dir, 2) // next tick retry succeeds
	if st := readEbpfState(t, dir); st["applied4"] != "3" || st["error"] != "" {
		t.Fatalf("state after retry: %v", st)
	}

	// backend switch away: detach, counters preserved in state
	os.WriteFile(filepath.Join(dir, ebpfBackendFile), []byte("backend=ipset\n"), 0644)
	m.sync(dir, 2)
	if !fake.detached {
		t.Fatal("not detached on backend switch")
	}
	if st := readEbpfState(t, dir); st["attached"] != "0" || st["hook"] != "none" || st["applied_total"] != "0" || st["drop4"] != "7" {
		t.Fatalf("state after detach: %v", st)
	}
}

func TestEbpfManagerLoadFailure(t *testing.T) {
	dir := t.TempDir()
	m := newEbpfManager()
	m.loadFn = func() (ebpfBackend, error) { return nil, errors.New("prog_load:operation not permitted") }
	os.WriteFile(filepath.Join(dir, ebpfBackendFile), []byte("backend=ebpf\n"), 0644)
	m.sync(dir, 2)
	st := readEbpfState(t, dir)
	if st["attached"] != "0" || !strings.HasPrefix(st["error"], "load:prog_load:") {
		t.Fatalf("state load failure: %v", st)
	}
	if strings.Contains(st["error"], " ") {
		t.Fatalf("error not sanitized: %q", st["error"])
	}
}

// TestEbpfRealLoad attempts a genuine load+attach+detach; skipped
// where the sandbox lacks privilege (expected off-device).
func TestEbpfRealLoad(t *testing.T) {
	be, err := ebpfLoad(false)
	if err != nil {
		t.Skipf("real eBPF load unavailable here (expected off-device): %v", err)
	}
	defer be.detachAndClose()
	if err := be.update(4, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("map update: %v", err)
	}
	if err := be.remove(4, netip.MustParseAddr("1.1.1.1")); err != nil {
		t.Fatalf("map delete: %v", err)
	}
	if _, _, err := be.counters(); err != nil {
		t.Fatalf("counters: %v", err)
	}
}

// fix54r9: verifier encoding audit. Real device rejected insn 60
// "BPF_MOV uses reserved fields": v6 counter index was emitted as
// emit(opMov64Imm, 8, 1, 0, 0) — src_reg=1 on a MOV|K. Every
// instruction class has reserved fields the verifier requires zero:
// ALU|K src=0; ALU|X off=0,imm=0 (END: src=0, imm=size);
// jumps|K src=0; JA dst=src=imm=0; CALL dst=src=off=0;
// EXIT all zero; LDX imm=0; ST src=0; STX imm=0 (XADD too);
// LD_IMM64 second slot all zero.
func TestEbpfEncodingReservedFields(t *testing.T) {
	auditEbpfInsns(t, buildEbpfProgram(3, 4, 5),
		map[int32]bool{ebpfHelperMapLookup: true, ebpfHelperSKBLoadBytes: true})
}

// auditEbpfInsns is the reserved-fields + helper-allowlist audit
// shared by the cgroup_skb and sock_addr programs.
func auditEbpfInsns(t *testing.T, insns []bpfInsn, allowedHelpers map[int32]bool) {
	t.Helper()
	for i, in := range insns {
		dst, src := in.dst(), in.src()
		if dst > 10 || src > 10 {
			t.Fatalf("insn %d reg out of range dst=%d src=%d", i, dst, src)
		}
		switch in.code {
		case opMov64Imm, opAdd64Imm, opAnd64Imm, opRsh64Imm:
			if src != 0 {
				t.Fatalf("insn %d ALU|K src_reg=%d must be 0", i, src)
			}
		case opMov64Reg:
			if in.off != 0 || in.imm != 0 {
				t.Fatalf("insn %d MOV|X off=%d imm=%d must be 0", i, in.off, in.imm)
			}
		case opEnd16BE:
			if src != 0 || in.off != 0 || (in.imm != 16 && in.imm != 32) {
				t.Fatalf("insn %d END src=%d off=%d imm=%d", i, src, in.off, in.imm)
			}
		case opJEQ64, opJNE64, opJEQ32:
			if src != 0 {
				t.Fatalf("insn %d JMP|K src_reg=%d must be 0", i, src)
			}
		case opJA:
			if dst != 0 || src != 0 || in.imm != 0 {
				t.Fatalf("insn %d JA dst=%d src=%d imm=%d must be 0", i, dst, src, in.imm)
			}
		case opCall:
			if dst != 0 || src != 0 || in.off != 0 {
				t.Fatalf("insn %d CALL dst=%d src=%d off=%d must be 0", i, dst, src, in.off)
			}
			if !allowedHelpers[in.imm] {
				t.Fatalf("insn %d CALL helper %d not in allowlist %v", i, in.imm, allowedHelpers)
			}
		case opExit:
			if dst != 0 || src != 0 || in.off != 0 || in.imm != 0 {
				t.Fatalf("insn %d EXIT reserved fields nonzero", i)
			}
		case opLDXB, opLDXH, opLDXW:
			if in.imm != 0 {
				t.Fatalf("insn %d LDX imm=%d must be 0", i, in.imm)
			}
		case opSTW:
			if src != 0 {
				t.Fatalf("insn %d ST src_reg=%d must be 0", i, src)
			}
		case opSTXW, opSTXDWXadd:
			if in.imm != 0 {
				t.Fatalf("insn %d STX imm=%d must be 0", i, in.imm)
			}
		case opLDImm64:
			if src != bpfPseudoMapFD || in.off != 0 {
				t.Fatalf("insn %d LD_IMM64 src=%d off=%d", i, src, in.off)
			}
			if i+1 >= len(insns) || insns[i+1] != (bpfInsn{}) {
				t.Fatalf("insn %d LD_IMM64 second slot not all zero", i)
			}
		case 0: // LD_IMM64 second slot, checked above
			if i == 0 || insns[i-1].code != opLDImm64 {
				t.Fatalf("insn %d stray zero insn", i)
			}
		default:
			t.Fatalf("insn %d unknown opcode %#x", i, in.code)
		}
	}
}

// fix54 attach-coexistence: sock_addr sendmsg fallback programs.
// Structure: uid-0 exemption first (helper 15, allowed here —
// unlike cgroup_skb), family + port-443 checks on exact-u32 ctx
// loads, LPM lookup on the shared trie, shared counter, drop=0 /
// allow=1 tail. ctx loads may only touch family@0, ip4@4 /
// ip6@8..20, port@24.
func TestEbpfSendmsgProgramStructure(t *testing.T) {
	for _, tc := range []struct {
		family   int
		mapFD    int
		wantCtx  []int16
		wantFam  int32
		wantCnt  int32
		wantInsn int
	}{
		{4, 201, []int16{0, 24, 4}, 2, 0, 31},
		{6, 202, []int16{0, 24, 8, 12, 16, 20}, 10, 1, 37},
	} {
		insns := buildEbpfSendmsgProgram(tc.family, tc.mapFD, 203)
		if len(insns) != tc.wantInsn {
			t.Fatalf("family %d insn count %d, want %d", tc.family, len(insns), tc.wantInsn)
		}
		auditEbpfInsns(t, insns, map[int32]bool{
			ebpfHelperMapLookup: true, ebpfHelperGetCurrentUIDGID: true})
		var helpers []int32
		var mapFDs []int32
		var ctxOffs []int16
		portCmp, famCmp, uidCmp := -1, -1, -1
		for i, in := range insns {
			switch in.code {
			case opJA, opJEQ64, opJNE64, opJEQ32:
				if target := i + 1 + int(in.off); target < 0 || target >= len(insns) {
					t.Fatalf("family %d insn %d jump target %d out of range", tc.family, i, target)
				}
			case opCall:
				helpers = append(helpers, in.imm)
				if in.imm == ebpfHelperSKBLoadBytes {
					t.Fatalf("family %d insn %d calls skb_load_bytes, not a sock_addr helper", tc.family, i)
				}
			case opLDImm64:
				mapFDs = append(mapFDs, in.imm)
			case opLDXW:
				if in.src() == 6 { // ctx
					ctxOffs = append(ctxOffs, in.off)
				} else if in.src() != 10 {
					t.Fatalf("family %d insn %d load base r%d, want r6 (ctx) or r10 (stack)",
						tc.family, i, in.src())
				}
			case opLDXB, opLDXH:
				t.Fatalf("family %d insn %d sub-u32 load %#x: program must use u32 ctx loads only",
					tc.family, i, in.code)
			}
			if in.code == opJNE64 && in.imm == 443 {
				portCmp = i
			}
			if in.code == opJNE64 && in.imm == tc.wantFam {
				famCmp = i
			}
			if in.code == opJEQ32 && in.dst() == 0 && in.imm == 0 {
				uidCmp = i
			}
		}
		wantHelpers := []int32{ebpfHelperGetCurrentUIDGID,
			ebpfHelperMapLookup, ebpfHelperMapLookup}
		if fmt.Sprint(helpers) != fmt.Sprint(wantHelpers) {
			t.Fatalf("family %d helpers %v, want %v", tc.family, helpers, wantHelpers)
		}
		if fmt.Sprint(mapFDs) != fmt.Sprint([]int32{int32(tc.mapFD), 203}) {
			t.Fatalf("family %d map fds %v, want [%d 203]", tc.family, mapFDs, tc.mapFD)
		}
		if fmt.Sprint(ctxOffs) != fmt.Sprint(tc.wantCtx) {
			t.Fatalf("family %d ctx offsets %v, want %v", tc.family, ctxOffs, tc.wantCtx)
		}
		// uid exemption precedes family/port checks and jumps to allow.
		if uidCmp < 0 || famCmp < 0 || portCmp < 0 || !(uidCmp < famCmp && famCmp < portCmp) {
			t.Fatalf("family %d check order uid=%d fam=%d port=%d", tc.family, uidCmp, famCmp, portCmp)
		}
		if target := uidCmp + 1 + int(insns[uidCmp].off); target != len(insns)-2 {
			t.Fatalf("family %d uid jeq target %d, want allow tail %d", tc.family, target, len(insns)-2)
		}
		// port normalisation: LDXW user_port, END32, RSH16, cmp 443.
		end, rsh := insns[portCmp-2], insns[portCmp-1]
		if end.code != opEnd16BE || end.imm != 32 || rsh.code != opRsh64Imm || rsh.imm != 16 {
			t.Fatalf("family %d port normalise = %+v %+v, want END32+RSH16", tc.family, end, rsh)
		}
		// counter index store for this family.
		foundCnt := false
		for _, in := range insns {
			if in.code == opSTW && in.dst() == 10 && in.off == -96 && in.imm == tc.wantCnt {
				foundCnt = true
			}
		}
		if !foundCnt {
			t.Fatalf("family %d counter index %d store not found", tc.family, tc.wantCnt)
		}
		tail := insns[len(insns)-4:]
		if tail[0].code != opMov64Imm || tail[0].imm != 0 || tail[1].code != opExit ||
			tail[2].code != opMov64Imm || tail[2].imm != 1 || tail[3].code != opExit {
			t.Fatalf("family %d tail = %+v, want drop/allow exits", tc.family, tail)
		}
	}
}

// Hook ownership: stale-own / foreign-multi / foreign-single /
// empty / mixed, plus the human-readable describe for the why.
func TestEbpfClassifyHook(t *testing.T) {
	own := ebpfProgInfo{id: 11, name: ebpfProgName, progType: bpfProgTypeCgroupSKB, tag: "aaaa"}
	netd := ebpfProgInfo{id: 12, name: "netd_egress", progType: bpfProgTypeCgroupSKB, tag: "0123abcd"}
	unknown := ebpfProgInfo{id: 13} // info lookup failed: foreign
	for _, tc := range []struct {
		name      string
		q         ebpfHookQuery
		wantClass ebpfHookClass
		wantOwn   int
		wantFgn   int
		wantDesc  string
	}{
		{"empty", ebpfHookQuery{}, ebpfHookEmpty, 0, 0,
			"existing=none flags=0 single-mode"},
		{"stale own single", ebpfHookQuery{progs: []ebpfProgInfo{own}},
			ebpfHookStaleOwn, 1, 0,
			"existing=nora_ebpf(type=8,tag=aaaa) flags=0 single-mode"},
		{"stale own multi", ebpfHookQuery{attachFlags: bpfFAllowMulti,
			progs: []ebpfProgInfo{own, own}}, ebpfHookStaleOwn, 2, 0, ""},
		{"foreign single (netd)", ebpfHookQuery{progs: []ebpfProgInfo{netd}},
			ebpfHookForeignSingle, 0, 1,
			"existing=netd_egress(type=8,tag=0123abcd) flags=0 single-mode"},
		{"foreign multi", ebpfHookQuery{attachFlags: bpfFAllowMulti,
			progs: []ebpfProgInfo{netd}}, ebpfHookForeignMulti, 0, 1,
			"existing=netd_egress(type=8,tag=0123abcd) flags=2 multi-mode"},
		{"own+foreign multi", ebpfHookQuery{attachFlags: bpfFAllowMulti,
			progs: []ebpfProgInfo{own, netd}}, ebpfHookForeignMulti, 1, 1, ""},
		{"unknown is foreign single", ebpfHookQuery{progs: []ebpfProgInfo{unknown}},
			ebpfHookForeignSingle, 0, 1,
			"existing=unknown#13 flags=0 single-mode"},
		{"override flag is not multi", ebpfHookQuery{attachFlags: 1,
			progs: []ebpfProgInfo{netd}}, ebpfHookForeignSingle, 0, 1, ""},
	} {
		class, ownGot, fgnGot := ebpfClassifyHook(tc.q)
		if class != tc.wantClass || len(ownGot) != tc.wantOwn || len(fgnGot) != tc.wantFgn {
			t.Fatalf("%s: class=%d own=%d foreign=%d, want %d/%d/%d",
				tc.name, class, len(ownGot), len(fgnGot), tc.wantClass, tc.wantOwn, tc.wantFgn)
		}
		if tc.wantDesc != "" && ebpfDescribeHook(tc.q) != tc.wantDesc {
			t.Fatalf("%s: describe %q, want %q", tc.name, ebpfDescribeHook(tc.q), tc.wantDesc)
		}
	}
}
