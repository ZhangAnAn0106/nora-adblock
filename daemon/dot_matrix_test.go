package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// newMatrixDaemon builds a daemon whose blocklist holds only ads.example
// and whose doh_hosts.txt holds only dot.pub, so the §0 decision matrix
// (SNI/DOH/DOT x port x name) has exactly one defined answer per cell.
func newMatrixDaemon(t *testing.T) *daemon {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "blocklist.txt"), []byte("ads.example\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "doh_hosts.txt"), []byte("dot.pub\n"), 0644); err != nil {
		t.Fatal(err)
	}
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	cfg := DefaultConfig()
	cfg.DNSFilter = false
	d := daemonWithConfig(cfg) // fix54r3: cfg is atomic.Pointer now
	d.lists = lm
	return d
}

// fakeIPTables creates a fake iptables that reports exactly nfqueue
// NFQUEUE rules for the mangle call and one REJECT rule for the filter
// call, so verifyRules can be driven without a kernel.
func fakeIPTables(t *testing.T, nfqueue int) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("case \"$*\" in *filter*) for i in 1 2 3 4 5 6 7 8; do echo '-A NORA_ADBLOCK_REJ -p tcp --dport 443 -j REJECT'; done;; esac\n")
	for i := 0; i < nfqueue; i++ {
		b.WriteString("echo '-A NORA_ADBLOCK -p tcp --dport 443 -j NFQUEUE --queue-num 1'\n")
	}
	if err := os.WriteFile(filepath.Join(dir, "iptables"), []byte(b.String()), 0755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// queue1Dports returns the --dport values of the queue-1 (SNI/DoT)
// rules setupCommands emits for cfg.
func queue1Dports(t *testing.T, cfg Config) []uint16 {
	t.Helper()
	lines := joinCmds(setupCommands(cfg, []int{0}, true))
	var got []uint16
	for _, l := range lines {
		if !strings.Contains(l, "--queue-num 1") {
			continue
		}
		fields := strings.Fields(l)
		for i, f := range fields {
			if f == "--dport" && i+1 < len(fields) {
				n, err := strconv.Atoi(fields[i+1])
				if err != nil {
					t.Fatalf("bad dport in %q", l)
				}
				got = append(got, uint16(n))
			}
		}
	}
	return got
}

// G1: the SNI/DoH/DoT decision matrix (§0). Every switch combination
// has one defined answer; in particular DoT must consult doh_hosts.txt
// even when DOH_FILTER is off.
func TestSNIBlockedMatrix(t *testing.T) {
	cases := []struct {
		sni, doh, dot bool
		port          uint16
		name          string
		want          bool
	}{
		{false, false, false, 443, "ads.example", false},
		{false, false, false, 853, "dot.pub", false},
		{true, false, false, 443, "ads.example", true},
		{true, false, false, 443, "dot.pub", false},
		{true, true, false, 443, "ads.example", true},
		{true, true, false, 443, "dot.pub", true},
		{false, true, false, 443, "ads.example", false},
		{false, true, false, 443, "dot.pub", true},
		{true, false, true, 853, "dot.pub", true},
		{true, false, true, 853, "ads.example", false}, // fix54r46: 853 只判 DoH 表，ad 黑名单不叠加
		{false, false, true, 853, "dot.pub", true},
		{false, false, true, 853, "ads.example", false},
		{false, true, true, 443, "dot.pub", true},
		{false, true, true, 853, "dot.pub", true},
	}
	for _, c := range cases {
		d := newMatrixDaemon(t) // blocklist=ads.example, doh_hosts=dot.pub
		c2 := d.config()        // fix54r3
		c2.SNIFilter, c2.DOHFilter, c2.DOTFilter = c.sni, c.doh, c.dot
		d.setConfig(c2)
		if got := d.sniBlocked(c.name, c.port); got != c.want {
			t.Errorf("SNI=%v DOH=%v DOT=%v %s:%d = %v, want %v",
				c.sni, c.doh, c.dot, c.name, c.port, got, c.want)
		}
	}
}

// G1: a user/safety whitelist entry rescues an endpoint on 853 too —
// BlockedDoH gives the whitelists priority, and DoT goes through it.
func TestDoTWhitelistWins(t *testing.T) {
	d := newMatrixDaemon(t)
	c2 := d.config() // fix54r3
	c2.SNIFilter, c2.DOTFilter = false, true
	d.setConfig(c2)
	if err := os.WriteFile(filepath.Join(dataDir(), "user_whitelist.txt"), []byte("dot.pub\n"), 0644); err != nil {
		t.Fatal(err)
	}
	d.lists.ReloadIfChanged()
	if d.sniBlocked("dot.pub", dotPort) {
		t.Fatal("user whitelist must win over doh_hosts on 853")
	}
}

// M1: SNI off + DOH on queues every SNI port (r50; 443+8443 in
// r49); SNI off + DOT on queues 853 only; both off queues nothing
// on queue 1.
func TestDoHQueueWithoutSNI(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SNIFilter = false
	cfg.DOHFilter = true
	if got := queue1Dports(t, cfg); len(got) != len(sniPorts) {
		t.Fatalf("SNI off + DOH on: queue-1 dports %v, want sniPorts %v", got, sniPorts)
	}
	cfg.DOHFilter = false
	cfg.DOTFilter = true
	if got := queue1Dports(t, cfg); len(got) != 1 || got[0] != 853 {
		t.Fatalf("SNI off + DOT on: queue-1 dports %v, want [853]", got)
	}
	cfg.DOTFilter = false
	if got := queue1Dports(t, cfg); len(got) != 0 {
		t.Fatalf("SNI off + DOH/DOT off: queue-1 dports %v, want []", got)
	}
}

// M1: verifyRules must count the 853 rule even with SNI off — a
// missing 853 rule is a real failure, not "ok=1".
func TestVerifyRulesDotWithoutSNI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	cfg := DefaultConfig()
	cfg.SNIFilter = false
	cfg.DOTFilter = true
	cfg.DNSFilter = false // isolate the 853 rule: want = 1 NFQUEUE
	cfg.DOHFilter = false
	// QUICMode=1 (default): the filter chain wants len(quicPorts) REJECTs, which the
	// fake echoes for the filter call regardless of nfqueue count.
	if fail := verifyRulesFake(t, fakeIPTables(t, 1), cfg); fail != 0 {
		t.Fatalf("verifyRules reported %d failure(s) with 1 NFQUEUE rule present", fail)
	}
	if fail := verifyRulesFake(t, fakeIPTables(t, 0), cfg); fail != 1 {
		t.Fatalf("verifyRules reported %d failure(s) with the 853 rule missing, want 1", fail)
	}
}

// 853 must be emitted by DOT_FILTER alone, independent of SNI_FILTER:
// with SNI off and DOT on there is exactly one --dport 853 rule and no
// SNI-port rules. (Plan 2 §4.2; the rules.go half is already the
// decoupled form from plan 1, so this test guards the merged tree.)
func TestDoTQueueWithoutSNI(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SNIFilter, cfg.DOHFilter, cfg.DOTFilter = false, false, true
	lines := joinCmds(setupCommands(cfg, []int{0}, true))
	n := 0
	for _, l := range lines {
		if strings.Contains(l, "--dport 853") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("853 independent rule missing: got %d --dport 853 in %s", n, lines)
	}
	for _, p := range []string{"--dport 443", "--dport 8443", "--dport 2053"} {
		if indexOf(lines, p) >= 0 {
			t.Errorf("SNI port rule %q emitted although SNIFilter is off: %s", p, lines)
		}
	}
}
