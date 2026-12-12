package main

// fix54r3 tests: P1-8 DNS_CAPTURE_ROOT ordering, P1-9 strict config
// values, P1-10 QUIC-exempt scope, P2 BoxProxy owner/exe validation
// and the criticalRuleChecks checklist for verifyRules.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- P1-8: DNS_CAPTURE_ROOT ---

func TestFix54r3DNSCaptureRootOrder(t *testing.T) {
	uids := []int{0, 10234}
	dnsUDP := "-p udp --dport 53 -j NFQUEUE --queue-num 0"
	dnsTCP := "-p tcp --dport 53 -j NFQUEUE --queue-num 0"
	mark := "--mark 16777216/16777216 -j RETURN"
	uid0 := "-A NORA_ADBLOCK -m owner --uid-owner 0 -j RETURN" // r48: not the 1053 relay rule
	uidApp := "--uid-owner 10234 -j RETURN"

	// fix54r27: DNS_CAPTURE_ROOT defaults ON; explicit off keeps the
	// historical order (exemptions first, DNS after).
	cfg := DefaultConfig()
	if !cfg.DNSCaptureRoot {
		t.Fatal("DNS_CAPTURE_ROOT must default on (r27)")
	}
	cfg.DNSCaptureRoot = false
	lines := joinCmds(setupCommands(cfg, uids, true))
	for _, ex := range []string{mark, uid0, uidApp} {
		if i, d := indexOf(lines, ex), indexOf(lines, dnsUDP); i < 0 || d < 0 || i > d {
			t.Errorf("default order: exemption %q at %d must precede DNS queue at %d", ex, i, d)
		}
	}

	// DNS_CAPTURE_ROOT=1 (r27 order): loopback, then proxy mark
	// exemptions, then both 53 queue rules, then uid exemptions.
	cfg.DNSCaptureRoot = true
	lines = joinCmds(setupCommands(cfg, uids, true))
	lo, du, dt := indexOf(lines, "-o lo -j RETURN"), indexOf(lines, dnsUDP), indexOf(lines, dnsTCP)
	if lo < 0 || du < 0 || dt < 0 || lo > du {
		t.Fatalf("capture order: lo=%d dnsUDP=%d dnsTCP=%d in %v", lo, du, dt, lines)
	}
	if i := indexOf(lines, mark); i < 0 || i > du {
		t.Errorf("capture order: mark exemption %q at %d must precede DNS queue at %d (Box core no loop)", mark, i, du)
	}
	for _, ex := range []string{uid0, uidApp} {
		if i := indexOf(lines, ex); i < 0 || i < dt {
			t.Errorf("capture order: uid exemption %q at %d must come after DNS tcp queue at %d", ex, i, dt)
		}
	}
	n := 0
	for _, l := range lines {
		if strings.Contains(l, "--dport 53 -j NFQUEUE") { // r42: 1053 RETURN also carries dport 53
			n++
		}
	}
	if n != 2 {
		t.Errorf("capture order: want exactly 2 DNS rules, got %d", n)
	}
	// SNI queues stay behind the exemptions either way.
	if i, q := indexOf(lines, uid0), indexOf(lines, "-p tcp --dport 443 -j NFQUEUE --queue-num 1"); i < 0 || q < 0 || i > q {
		t.Errorf("capture order: uid exemption at %d must precede SNI queue at %d", i, q)
	}

	// Capture without DNS_FILTER emits no 53 rules at all.
	cfg.DNSFilter = false
	lines = joinCmds(setupCommands(cfg, uids, true))
	if i := indexOf(lines, "--dport 53 -j NFQUEUE"); i >= 0 {
		t.Errorf("DNS rule emitted although DNS_FILTER is off: %q", lines[i])
	}

	// Config key parsing (strict bool: illegal keeps default false).
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	if c := loadConfig(writeConfig(t, dir, "DNS_CAPTURE_ROOT=1\n")); !c.DNSCaptureRoot {
		t.Error("DNS_CAPTURE_ROOT=1 not parsed")
	}
	if c := loadConfig(writeConfig(t, dir, "DNS_CAPTURE_ROOT=0\n")); c.DNSCaptureRoot {
		t.Error("DNS_CAPTURE_ROOT=0 not parsed")
	}
	if c := loadConfig(writeConfig(t, dir, "DNS_CAPTURE_ROOT=yes\n")); !c.DNSCaptureRoot {
		t.Error("DNS_CAPTURE_ROOT=yes must keep the default (on, r27)")
	}
}

// --- P1-9: strict config values ---

func TestFix54r3ConfigStrictValues(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	load := func(body string) Config { return loadConfig(writeConfig(t, dir, body)) }

	// Bool: empty/illegal keeps the default instead of meaning off.
	if c := load("ENABLED=\n"); !c.Enabled {
		t.Error("ENABLED= (empty) must keep default on, not silently disable")
	}
	if c := load("ENABLED=yes\nDNS_FILTER=2\n"); !c.Enabled || !c.DNSFilter {
		t.Error("illegal bool values must keep defaults (on)")
	}
	if c := load("ENABLED=0\n"); c.Enabled {
		t.Error("ENABLED=0 must still turn off")
	}
	if c := load("CONN_LOG=yes\n"); c.ConnLog {
		t.Error("CONN_LOG=yes must keep default off")
	}

	// Int: illegal/out-of-range/empty keeps the default.
	c := load("QUIC_MODE=abc\nCLOUD_INTERVAL_HOURS=\nCONN_LOG_MAX=5\nBLOCK_OBSERVE_KEEP=999\n")
	if c.QUICMode != 1 || c.CloudIntervalHours != 24 || c.ConnLogMax != 200 || c.BlockObserveKeep != 7 {
		t.Errorf("illegal ints must keep defaults, got QUICMode=%d CloudIntervalHours=%d ConnLogMax=%d BlockObserveKeep=%d",
			c.QUICMode, c.CloudIntervalHours, c.ConnLogMax, c.BlockObserveKeep)
	}
	if c := load("CONN_LOG_MAX=50\nCLOUD_INTERVAL_HOURS=12\n"); c.ConnLogMax != 50 || c.CloudIntervalHours != 12 {
		t.Error("valid ints must still parse")
	}

	// Lists: empty/all-invalid keeps the default list.
	c = load("PROXY_UIDS=\nPROXY_PACKAGES=\nPROXY_MARKS=\nQUIC_EXEMPT_PACKAGES=\n")
	if len(c.ProxyUIDs) != 1 || c.ProxyUIDs[0] != 0 {
		t.Errorf("PROXY_UIDS= must keep default [0], got %v", c.ProxyUIDs)
	}
	if len(c.ProxyPkgs) != 1 || c.ProxyPkgs[0] != "com.boxproxy.box" {
		t.Errorf("PROXY_PACKAGES= must keep default, got %v", c.ProxyPkgs)
	}
	if len(c.ProxyMarks) != 3 {
		t.Errorf("PROXY_MARKS= must keep default marks, got %v", c.ProxyMarks)
	}
	if len(c.QUICExemptPkgs) != 0 {
		t.Errorf("QUIC_EXEMPT_PACKAGES= must keep default empty, got %v", c.QUICExemptPkgs)
	}
	c = load("PROXY_UIDS=abc\nPROXY_MARKS=0\n")
	if len(c.ProxyUIDs) != 1 || c.ProxyUIDs[0] != 0 || len(c.ProxyMarks) != 3 {
		t.Errorf("all-invalid lists must keep defaults, got uids=%v marks=%v", c.ProxyUIDs, c.ProxyMarks)
	}
	// Partially invalid: valid entries survive.
	c = load("PROXY_UIDS=0,xyz,10234\nPROXY_MARKS=123,bad\n")
	if len(c.ProxyUIDs) != 2 || c.ProxyUIDs[1] != 10234 {
		t.Errorf("PROXY_UIDS partial-invalid: got %v", c.ProxyUIDs)
	}
	if len(c.ProxyMarks) != 1 || c.ProxyMarks[0] != 123 {
		t.Errorf("PROXY_MARKS partial-invalid: got %v", c.ProxyMarks)
	}
	// Valid lists still replace the defaults.
	c = load("PROXY_UIDS=0,10381\nPROXY_PACKAGES=com.example.proxy\n")
	if len(c.ProxyUIDs) != 2 || len(c.ProxyPkgs) != 1 || c.ProxyPkgs[0] != "com.example.proxy" {
		t.Errorf("valid lists must parse, got uids=%v pkgs=%v", c.ProxyUIDs, c.ProxyPkgs)
	}

	// Malformed line: warned and skipped, other keys still apply.
	if c := load("NOT_A_KEY_VALUE\nDNS_FILTER=0\n"); c.DNSFilter {
		t.Error("keys after a malformed line must still apply")
	}
}

func TestFix54r3ConfigScannerLongLine(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	// A 100K comment line used to kill the Scanner (64K cap) and
	// silently drop every key after it; with the raised Buffer the
	// following key applies.
	body := "#" + strings.Repeat("x", 100*1024) + "\nDNS_FILTER=0\n"
	if c := loadConfig(writeConfig(t, dir, body)); c.DNSFilter {
		t.Error("key after a 100K line must apply (Scanner Buffer)")
	}
	// Beyond even the raised cap: parse stops, earlier keys stand,
	// later keys keep defaults (and sc.Err is logged, not silent).
	body = "DNS_FILTER=0\n#" + strings.Repeat("x", 1100*1024) + "\nSNI_FILTER=0\n"
	c := loadConfig(writeConfig(t, dir, body))
	if c.DNSFilter {
		t.Error("key before the over-long line must apply")
	}
	if !c.SNIFilter {
		t.Error("key after an over-long line must keep its default")
	}
}

// --- P1-10: QUIC exempt scope ---

func TestFix54r3QUICExemptScopedUDP443(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	old := packagesListPath
	packagesListPath = filepath.Join(dir, "packages.list")
	t.Cleanup(func() { packagesListPath = old })
	if err := os.WriteFile(packagesListPath, []byte("com.example.game 10501 0 /data/app/x base.apk\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.QUICExemptPkgs = []string{"com.example.game"}

	for name, lines := range map[string][]string{
		"mangle": joinCmds(setupCommands(cfg, []int{0}, false)),
		"filter": joinCmds(rejectCommands(cfg, []int{0}, false, false)),
	} {
		want := "-p udp --dport 443 -m owner --uid-owner 10501 -j RETURN"
		if indexOf(lines, want) < 0 {
			t.Errorf("%s: scoped QUIC exempt rule %q missing in %v", name, want, lines)
		}
		// No unscoped RETURN for that uid anywhere: DNS/SNI of the
		// exempt app must still reach the queues.
		for _, l := range lines {
			// r49: exemption is scoped to the QUIC ports (443 +
			// alt-HTTPS, +853 DoQ under DOT in filter).
			scoped := false
			for _, p := range []string{"443", "8443", "2053", "2083", "2087", "2096", "853"} {
				if strings.Contains(l, "-p udp --dport "+p+" ") {
					scoped = true
				}
			}
			if strings.Contains(l, "--uid-owner 10501") && !scoped {
				t.Errorf("%s: unscoped QUIC exempt RETURN leaks all traffic: %q", name, l)
			}
		}
	}
	lines := joinCmds(setupCommands(cfg, []int{0}, false))
	if indexOf(lines, "--dport 53 -j NFQUEUE") < 0 || indexOf(lines, "-p tcp --dport 443 -j NFQUEUE --queue-num 1") < 0 {
		t.Error("DNS/SNI queue rules must remain for QUIC-exempt apps")
	}
}

// --- P2: criticalRuleChecks ---

func findCheck(checks []RuleCheck, substr string) int {
	for i, c := range checks {
		if strings.Contains(c.String(), substr) {
			return i
		}
	}
	return -1
}

func TestFix54r3CriticalRuleChecks(t *testing.T) {
	cfg := DefaultConfig()
	checks := criticalRuleChecks(cfg, []int{0, 10234}, true, false)
	for _, want := range []string{
		"-t mangle -C " + ChainName + " -o lo -j RETURN",
		"--mark 16777216/16777216 -j RETURN",
		"--uid-owner 10234 -j RETURN",
		"-p udp --dport 53 -j NFQUEUE --queue-num 0 --queue-bypass",
		"-p tcp --dport 53 -j NFQUEUE --queue-num 0 --queue-bypass",
		"-p tcp --dport 443 -j NFQUEUE --queue-num 1 --queue-bypass",
		"-t mangle -C OUTPUT -j " + ChainName,
		"-t filter -C " + RejectChainName + " -p udp --dport 443 -j REJECT",
		"-t filter -C OUTPUT -j " + RejectChainName,
	} {
		if findCheck(checks, want) < 0 {
			t.Errorf("critical checks missing %q", want)
		}
	}
	for _, c := range checks {
		if len(c.Args) == 0 || (c.Table != "mangle" && c.Table != "filter") {
			t.Errorf("malformed check %+v", c)
		}
	}
	// fix54r27: capture defaults on -- checklist order is mark, then
	// DNS, then uid exemptions.
	if d, m, u := findCheck(checks, "--dport 53 -j NFQUEUE"), findCheck(checks, "--mark 16777216"), findCheck(checks, "-C NORA_ADBLOCK -m owner --uid-owner 0 -j RETURN"); d < 0 || m < 0 || u < 0 || m > d || d > u {
		t.Errorf("capture checklist order: mark=%d dns=%d uid=%d", m, d, u)
	}
	cfg.DNSCaptureRoot = false
	checks = criticalRuleChecks(cfg, []int{0, 10234}, true, false)
	if d, u := findCheck(checks, "--dport 53 -j NFQUEUE"), findCheck(checks, "-C NORA_ADBLOCK -m owner --uid-owner 0 -j RETURN"); d < 0 || u < 0 || u > d {
		t.Errorf("no-capture checklist order: uid=%d dns=%d", u, d)
	}
	// No reject features => no filter checks at all.
	cfg = DefaultConfig()
	cfg.QUICMode, cfg.DOHFilter = 0, false
	for _, c := range criticalRuleChecks(cfg, []int{0}, false, false) {
		if c.Table == "filter" {
			t.Errorf("filter check emitted although needReject is false: %v", c)
		}
	}
}

// --- P2: BoxProxy app-core owner/exe validation ---

const fix54r3CoreCmdline = "mihomo\x00-d\x00/data/user/0/com.boxproxy.box/files/box/mihomo\x00" +
	"-f\x00/data/user/0/com.boxproxy.box/files/box/state/config/startup-config.yaml\x00"

func TestFix54r3BoxAppCoreOwnerValidation(t *testing.T) {
	// Forged marker from an app uid: must not count.
	_, procRootDir := withPIDFixtures(t)
	plantProcCmdline(t, procRootDir, 20001, fix54r3CoreCmdline)
	plantProcStatus(t, procRootDir, 20001, 10501)
	if detectBoxProxy() {
		t.Error("marker cmdline from a non-root uid must not count as BoxProxy running")
	}
	// Root-owned (the real core): counts.
	plantProcStatus(t, procRootDir, 20001, 0)
	if !detectBoxProxy() {
		t.Error("root-owned core with marker must count as running")
	}
	// Status unreadable/missing: fail closed.
	plantProcStatus(t, procRootDir, 20001, -1)
	if detectBoxProxy() {
		t.Error("core candidate with unreadable status must not count as running")
	}
}

func TestFix54r3BoxAppCoreExeValidation(t *testing.T) {
	_, procRootDir := withPIDFixtures(t)
	plantProcCmdline(t, procRootDir, 20002, fix54r3CoreCmdline) // uid 0 via helper
	// exe is a shell (panel script carrying the marker): vetoed.
	plantProcExe(t, procRootDir, 20002, "/system/bin/sh")
	if detectBoxProxy() {
		t.Error("marker candidate whose exe is a shell must not count as running")
	}
	// exe is the core binary: counts.
	plantProcExe(t, procRootDir, 20002, "/data/user/0/com.boxproxy.box/files/box/mihomo")
	if !detectBoxProxy() {
		t.Error("root core with core exe must count as running")
	}
}

func TestFix54r3BoxAppCoreShellArgv0(t *testing.T) {
	_, procRootDir := withPIDFixtures(t)
	plantProcCmdline(t, procRootDir, 20003,
		"sh\x00-c\x00grep com.boxproxy.box/files/box/ /proc/*/cmdline\x00")
	if detectBoxProxy() {
		t.Error("sh -c carrying the marker must not count as BoxProxy running")
	}
}
