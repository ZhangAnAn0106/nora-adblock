package main

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"
)

func TestTCProgramEncoding(t *testing.T) {
	insns := buildEbpfTCProgram(3, 4, 5)
	if len(insns) < 50 {
		t.Fatalf("too few insns %d", len(insns))
	}
	helpers := map[int32]int{}
	for i, in := range insns {
		if in.code == opCall {
			helpers[in.imm]++
			if in.imm != ebpfHelperMapLookup && in.imm != ebpfHelperSKBLoadBytes {
				t.Fatalf("insn %d helper %d not in tc allowlist", i, in.imm)
			}
		}
		if in.code == opMov64Imm && in.src() != 0 {
			t.Fatalf("insn %d MOV reserved src=%d", i, in.src())
		}
	}
	if helpers[ebpfHelperSKBLoadBytes] != 1 || helpers[ebpfHelperMapLookup] != 3 {
		t.Fatalf("helpers=%v", helpers)
	}
	// return codes: TC_ACT_PIPE=3 allow-continue, TC_ACT_SHOT=2 drop; OK=0 must NOT appear (starves later filters)
	var rets []int32
	for i, in := range insns {
		if in.code == opExit && i > 0 && insns[i-1].code == opMov64Imm && insns[i-1].dst() == 0 {
			rets = append(rets, insns[i-1].imm)
		}
	}
	seen := map[int32]bool{}
	for _, r := range rets {
		seen[r] = true
	}
	if !seen[tcActPipe] || !seen[tcActShot] || seen[0] {
		t.Fatalf("return codes %v", rets)
	}
}

func TestTCNetlinkMsgs(t *testing.T) {
	q := buildTCQdiscMsg(7, 42, false)
	if binary.NativeEndian.Uint32(q[0:4]) != uint32(len(q)) {
		t.Fatal("qdisc len")
	}
	if binary.NativeEndian.Uint16(q[4:6]) != rtmNewQdisc {
		t.Fatal("qdisc type")
	}
	if got := int32(binary.NativeEndian.Uint32(q[20:24])); got != 7 {
		t.Fatalf("ifindex=%d", got)
	}
	if binary.NativeEndian.Uint32(q[28:32]) != tcHClsact {
		t.Fatal("parent clsact")
	}
	f := buildTCFilterMsg(7, 99, 43, false)
	if binary.NativeEndian.Uint16(f[4:6]) != rtmNewTfilter {
		t.Fatal("filter type")
	}
	if binary.NativeEndian.Uint32(f[24:28]) != tcFilterHandle {
		t.Fatal("handle")
	}
	if binary.NativeEndian.Uint32(f[28:32]) != tcHEgress {
		t.Fatal("parent egress")
	}
	// prog fd present in attrs
	found := false
	for i := 0; i+4 <= len(f); i++ {
		if binary.NativeEndian.Uint32(f[i:i+4]) == 99 {
			found = true
		}
	}
	if !found {
		t.Fatal("prog fd not in filter msg")
	}
	d := buildTCFilterMsg(7, 0, 44, true)
	if binary.NativeEndian.Uint16(d[4:6]) != rtmDelTfilter {
		t.Fatal("del type")
	}
}

func TestTCInterfacesExcludeLoopback(t *testing.T) {
	ifs, err := tcInterfaces()
	if err != nil {
		t.Skip(err)
	}
	for _, ifi := range ifs {
		if ifi.Name == "lo" {
			t.Fatal("loopback included")
		}
	}
}

func TestEbpfHookResultsFormat(t *testing.T) {
	ebpfLastHookResults = nil
	ebpfRecordHook("egress", fmt.Errorf("attach_multi:operation not permitted"))
	ebpfRecordHook("sendmsg", fmt.Errorf("sendmsg:udp4:attach_multi:x"))
	ebpfRecordHook("tc", nil)
	if len(ebpfLastHookResults) != 3 {
		t.Fatalf("want 3 hook lines, got %v", ebpfLastHookResults)
	}
	for i, want := range []string{"hook:egress=fail:", "hook:sendmsg=fail:", "hook:tc=ok"} {
		if !strings.HasPrefix(ebpfLastHookResults[i], want) {
			t.Fatalf("line %d = %q, want prefix %q", i, ebpfLastHookResults[i], want)
		}
	}
}

func TestTCAttrEnumAndIfaceFilter(t *testing.T) {
	if tcFilterPrio < 1000 {
		t.Fatalf("filter prio %d too high precedence, starves Box", tcFilterPrio)
	}
	if tcaBpfFD != 6 || tcaBpfName != 7 || tcaBpfFlags != 8 {
		t.Fatalf("TCA_BPF enum fd=%d name=%d flags=%d", tcaBpfFD, tcaBpfName, tcaBpfFlags)
	}
	for _, n := range []string{"wlan0", "rmnet_data0", "ccmni1", "eth0"} {
		if !tcIfaceWanted(n) {
			t.Fatalf("%s should be wanted", n)
		}
	}
	for _, n := range []string{"ifb0", "lo", "dummy0", "tun0", "sit0", "ap0", "swlan0", "p2p0", "rndis0", "usb0"} {
		if tcIfaceWanted(n) {
			t.Fatalf("%s should be skipped", n)
		}
	}
}

func TestParseNlMsgErrorExtack(t *testing.T) {
	// hdr(16) + error(-22) + orig hdr(16) + attr msg
	buf := make([]byte, 36)
	binary.NativeEndian.PutUint16(buf[6:8], 0x0200) // NLM_F_ACK_TLVS
	code := int32(-22)
	binary.NativeEndian.PutUint32(buf[16:20], uint32(code))
	msg := append([]byte("bad attr"), 0)
	attr := make([]byte, 4)
	binary.NativeEndian.PutUint16(attr[0:2], uint16(4+len(msg)))
	binary.NativeEndian.PutUint16(attr[2:4], 1)
	buf = append(buf, attr...)
	buf = append(buf, msg...)
	err := parseNlMsgError(buf)
	if err == nil || !strings.Contains(err.Error(), "bad attr") {
		t.Fatalf("extack err=%v", err)
	}
	if parseNlMsgError(make([]byte, 36)) != nil {
		t.Fatal("ack should be nil")
	}
}
