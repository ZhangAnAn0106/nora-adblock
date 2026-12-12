package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// BlockedDoH: endpoint in doh_hosts.txt is blocked only when DOH_FILTER
// is on in the caller — here we test the list predicate itself — and
// the whitelists always win, so a rescued endpoint can never hard-break
// an app with no way back from the panel.
func TestBlockedDoHWhitelistWins(t *testing.T) {
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "dns.google\n")
	writeList(t, dir, "safety_whitelist.txt", "dns.alidns.com\n")
	writeList(t, dir, "doh_hosts.txt", "dns.google\ndns.alidns.com\ndoh.pub\n")
	lm := NewListManager(dir)
	if !lm.ReloadIfChanged() {
		t.Fatal("initial load not reported as change")
	}
	// plain endpoint: blocked by the DoH table
	if !lm.BlockedDoH("doh.pub") {
		t.Error("doh.pub should be a blocked DoH endpoint")
	}
	if !lm.BlockedDoH("sub.doh.pub") {
		t.Error("sub.doh.pub should match the DoH endpoint by suffix")
	}
	// user whitelist rescues it
	if lm.BlockedDoH("dns.google") {
		t.Error("dns.google is user-whitelisted and must not be DoH-blocked")
	}
	// safety whitelist rescues it
	if lm.BlockedDoH("dns.alidns.com") {
		t.Error("dns.alidns.com is safety-whitelisted and must not be DoH-blocked")
	}
	// MatchDoH reports reality (for the watch log), ignoring whitelists
	if !lm.MatchDoH("dns.google") {
		t.Error("MatchDoH(dns.google) should still be true for diagnostics")
	}
	if lm.MatchDoH("unrelated.org") {
		t.Error("MatchDoH(unrelated.org) must be false")
	}
	if lm.DohCounts() != 3 {
		t.Errorf("DohCounts()=%d, want 3", lm.DohCounts())
	}
	// hot reload: removing an endpoint unblocks it within one tick
	writeList(t, dir, "doh_hosts.txt", "dns.google\ndns.alidns.com\n")
	bumpMtime(t, dir, "doh_hosts.txt")
	if !lm.ReloadIfChanged() {
		t.Fatal("doh_hosts.txt reload not detected")
	}
	if lm.BlockedDoH("doh.pub") {
		t.Error("doh.pub should be unblocked after removal from doh_hosts.txt")
	}
	if lm.DohCounts() != 2 {
		t.Errorf("DohCounts()=%d after reload, want 2", lm.DohCounts())
	}
}

func TestValidCIDR(t *testing.T) {
	cases := []struct {
		s    string
		v6   bool
		want bool
	}{
		{"8.8.8.8/32", false, true},
		{"1.1.1.1/32", false, true},
		{"10.0.0.0/24", false, true},   // /24 is the widest v4 prefix accepted
		{"10.0.0.0/8", false, false},   // 1.3.3: v4 floor is /24, /8 is refused
		{"8.8.8.8/33", false, false},   // prefix over 32
		{"8.8.8.8/0", false, false},    // prefix 0 rejected
		{"1.2.3.256/32", false, false}, // octet over 255
		{"1.2.3/32", false, false},     // only 3 octets
		{"8.8.8.8", false, false},      // no slash
		{"", false, false},
		{"2001:4860:4860::8888/128", true, true},
		{"2606:4700:4700::1111/128", true, true},
		{"2001:db8::1/64", true, true},
		{"2001:db8::/64", true, true},  // /64 is the widest v6 prefix accepted
		{"::1/128", true, false},       // fix54r3: loopback rejected (was accepted)
		{"::/0", true, false},          // prefix 0 rejected
		{"2001:db8::/32", true, false}, // 1.3.3: v6 floor is /64, /32 is refused
		{"2001:0db8:0000:0000:0000:0000:0000:0001/128", true, true},
		{"1::2::3/64", true, false},                // two "::" compressions
		{"2001:db8:1:2:3:4:5:6:7/64", true, false}, // 9 groups
		{"2001:db8::gggg/64", true, false},         // non-hex group
		{"2001:db8::12345/64", true, false},        // group over 4 hex digits
		{"2001:4860:4860::8888/129", true, false},  // prefix over 128
		{"2001:4860:4860::8888", true, false},      // no slash
		// fix54r3 (P2): unspecified/loopback/link-local/multicast
		// rejected even inside the prefix floors
		{"0.0.0.0/32", false, false},
		{"0.0.0.0/24", false, false},
		{"127.0.0.1/32", false, false},
		{"127.0.0.0/24", false, false},
		{"127.1.2.3/32", false, false},
		{"169.254.1.1/32", false, false},
		{"169.254.0.0/24", false, false},
		{"224.0.0.1/32", false, false}, // multicast
		{"::/128", true, false},        // unspecified
		{"::/64", true, false},
		{"fe80::1/128", true, false}, // link-local
		{"fe80::/64", true, false},
		{"febf::1/128", true, false},          // fe80::/10 top end
		{"ff02::1/128", true, false},          // multicast
		{"::ffff:127.0.0.1/128", true, false}, // mapped loopback
		{"192.168.1.1/32", false, true},       // private LAN stays allowed
		{"fd00::1/128", true, true},           // ULA stays allowed
		{"8.8.8.8/32", true, false},           // v4 address in the v6 table
		{"2001:db8::1/64", false, false},      // v6 address in the v4 table
	}
	for _, tc := range cases {
		if got := validCIDR(tc.s, tc.v6); got != tc.want {
			t.Errorf("validCIDR(%q, v6=%v)=%v, want %v", tc.s, tc.v6, got, tc.want)
		}
	}
}

func TestLoadDoHNetsFamilySplit(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	content := "# comment\n" +
		"4 8.8.8.8/32\n" +
		"4 1.1.1.1/32\n" +
		"6 2001:4860:4860::8888/128\n" +
		"6 2606:4700:4700::1111/128\n" +
		"4 bad-line-here\n" +
		"6 1::2::3/64\n" +
		"4 9.9.9.9/33\n"
	if err := os.WriteFile(filepath.Join(dir, "doh_nets.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	v4 := loadDoHNets(false)
	if len(v4) != 2 || v4[0] != "8.8.8.8/32" || v4[1] != "1.1.1.1/32" {
		t.Errorf("v4 nets = %v, want [8.8.8.8/32 1.1.1.1/32]", v4)
	}
	v6 := loadDoHNets(true)
	if len(v6) != 2 || v6[0] != "2001:4860:4860::8888/128" || v6[1] != "2606:4700:4700::1111/128" {
		t.Errorf("v6 nets = %v, want [2001:4860:4860::8888/128 2606:4700:4700::1111/128]", v6)
	}
	// missing file: no nets, no crash (fresh install before first seed)
	if err := os.Remove(filepath.Join(dir, "doh_nets.txt")); err != nil {
		t.Fatal(err)
	}
	if got := loadDoHNets(false); len(got) != 0 {
		t.Errorf("missing file: loadDoHNets = %v, want empty", got)
	}
}

// DoH IP rules are family-specific: a v6 CIDR must never appear in the
// IPv4 chain (iptables would log an error on every re-apply) and vice
// versa, and they only exist while DOH_FILTER is on.
func TestDoHNetRulesFamilySplit(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	content := "4 8.8.8.8/32\n6 2001:4860:4860::8888/128\n"
	if err := os.WriteFile(filepath.Join(dir, "doh_nets.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DOHFilter = true
	v4 := joinCmds(rejectCommands(cfg, []int{0}, false, false))
	if indexOf(v4, "-p tcp --dport 443 -d 8.8.8.8/32 -j REJECT") < 0 {
		t.Error("v4 chain missing the 8.8.8.8/32 REJECT rule")
	}
	if indexOf(v4, "2001:4860:4860::8888/128") >= 0 {
		t.Error("v6 CIDR leaked into the v4 chain")
	}
	v6 := joinCmds(rejectCommands(cfg, []int{0}, false, true))
	if indexOf(v6, "-p tcp --dport 443 -d 2001:4860:4860::8888/128 -j REJECT") < 0 {
		t.Error("v6 chain missing the 2001:4860:4860::8888/128 REJECT rule")
	}
	if indexOf(v6, "8.8.8.8/32") >= 0 {
		t.Error("v4 CIDR leaked into the v6 chain")
	}
	// DOH_FILTER off: no CIDR rules on either family.
	cfg.DOHFilter = false
	if indexOf(joinCmds(rejectCommands(cfg, []int{0}, false, false)), "8.8.8.8/32") >= 0 {
		t.Error("DoH CIDR rule emitted although DOH_FILTER is off")
	}
}

// QUIC exempt packages resolve to uid-owner RETURN rules placed before
// the QUIC rule, so those apps skip QUIC (and the queues) entirely.
func TestQUICExemptPackages(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	// resolvePackageUIDs reads packages.list; point it at a fake one.
	old := packagesListPath
	packagesListPath = filepath.Join(dir, "packages.list")
	defer func() { packagesListPath = old }()
	if err := os.WriteFile(packagesListPath, []byte("com.example.game 10501 0 /data/app/x base.apk\ncom.other.app 10502 0 /data/app/y base.apk\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.QUICExemptPkgs = []string{"com.example.game"}
	// the exemption lives in both chains: mangle (skip the queues) and
	// filter (skip the REJECT). The QUIC rule itself is filter-only.
	lines := joinCmds(setupCommands(cfg, []int{0}, false))
	if indexOf(lines, "-m owner --uid-owner 10501 -j RETURN") < 0 {
		t.Fatal("QUIC exempt uid rule missing from the mangle chain")
	}
	if indexOf(lines, "REJECT") >= 0 {
		t.Error("mangle chain must not carry REJECT rules")
	}
	rej := joinCmds(rejectCommands(cfg, []int{0}, false, false))
	ex := indexOf(rej, "-m owner --uid-owner 10501 -j RETURN")
	if ex < 0 {
		t.Fatal("QUIC exempt uid rule missing from the filter chain")
	}
	q := indexOf(rej, "-p udp --dport 443 -j REJECT")
	if q < 0 || ex > q {
		t.Error("QUIC exempt RETURN must precede the QUIC REJECT rule")
	}
	if indexOf(rej, "--uid-owner 10502") >= 0 {
		t.Error("non-exempt package got an exemption rule")
	}
}

// G2: a bad doh_nets.txt line is logged exactly once per process, even
// when warnBadDoHNets runs repeatedly (startup + every re-apply). The
// CIDRs used here must not collide with other tests' bad lines: the
// seen-map is process-global, so a shared CIDR would be suppressed.
func TestWarnBadDoHNetsOnce(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	content := "4 0.0.0.0/1\n" + // v4 prefix below the /24 floor
		"6 ::/1\n" + // v6 prefix below the /64 floor
		"6 1.1.1.0/24\n" + // v4 address in the v6 family
		"4 1.2.3.0/24\n" // good line: must never be logged
	if err := os.WriteFile(filepath.Join(dir, "doh_nets.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	// logf always writes to stderr, so capture it (the daemon.log file
	// write goes to the temp data dir and is not needed here).
	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = w
	warnBadDoHNets()
	warnBadDoHNets()
	w.Close()
	os.Stderr = oldStderr
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"0.0.0.0/1", "::/1", "1.1.1.0/24"} {
		if got := strings.Count(string(out), "ignoring \""+bad+"\""); got != 1 {
			t.Errorf("bad line %q logged %d times, want 1\noutput:\n%s", bad, got, out)
		}
	}
	if strings.Contains(string(out), "1.2.3.0/24") {
		t.Errorf("good line 1.2.3.0/24 must not be logged\noutput:\n%s", out)
	}
}
