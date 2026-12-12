package main

import (
	"strconv"
	"strings"
	"testing"
)

// fix54r45: SelfMark RETURN must precede the DNS NFQUEUE rule even with
// Box absent and DNS_CAPTURE_ROOT on (builder flood root cause).
func TestR45SelfMarkBeforeDNSQueue(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DNSFilter = true
	cfg.DNSCaptureRoot = true
	lines := joinCmds(setupCommands(cfg, []int{0}, false))
	self := "-m mark --mark " + strconv.FormatUint(uint64(SelfMark), 10) + "/"
	si, qi := indexOf(lines, self), indexOf(lines, "--dport 53 -j NFQUEUE")
	if si < 0 || qi < 0 || si > qi {
		t.Fatalf("SelfMark RETURN (%d) must precede DNS queue (%d): %s", si, qi, strings.Join(lines, "\n"))
	}
	if SelfMark == ConnMarkAllow || SelfMark == ConnMarkBlock || SelfMark == 0 {
		t.Fatal("SelfMark collides")
	}
}
