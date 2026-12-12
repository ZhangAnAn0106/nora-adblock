package main

import (
	"strconv"
	"strings"
	"testing"

	nfqueue "github.com/florianl/go-nfqueue"
)

func joinCmds(cmds [][]string) []string {
	out := make([]string, len(cmds))
	for i, c := range cmds {
		out[i] = strings.Join(c, " ")
	}
	return out
}

func indexOf(lines []string, substr string) int {
	for i, l := range lines {
		if strings.Contains(l, substr) {
			return i
		}
	}
	return -1
}

func TestSetupCommandsExemptionsFirst(t *testing.T) {
	cfg := DefaultConfig()
	uids := []int{0, 10234} // root (core) + resolved BoxProxy app uid
	lines := joinCmds(setupCommands(cfg, uids, true))

	firstQueue := indexOf(lines, "NFQUEUE")
	if firstQueue < 0 {
		t.Fatal("no NFQUEUE rule generated")
	}
	// fix54r27: loopback + proxy mark exemptions precede the first
	// NFQUEUE rule (DNS capture); uid exemptions follow the DNS queue
	// but still precede the SNI queue.
	for _, want := range []string{
		"-o lo -j RETURN",
		"--mark 16777216/16777216 -j RETURN", // proxy TPROXY mark
		"--mark 33554432/33554432 -j RETURN",
		"--mark 50331648/50331648 -j RETURN",
	} {
		i := indexOf(lines, want)
		if i < 0 {
			t.Errorf("missing rule %q", want)
		} else if i > firstQueue {
			t.Errorf("exemption %q comes after first NFQUEUE rule", want)
		}
	}
	for _, want := range []string{"--uid-owner 0 -j RETURN", "--uid-owner 10234 -j RETURN"} {
		i, q := indexOf(lines, want), indexOf(lines, "--dport 443 -j NFQUEUE")
		if i < 0 || q < 0 || i > q {
			t.Errorf("uid exemption %q at %d must precede SNI queue at %d", want, i, q)
		}
	}
	// DNS + SNI queues present, all with bypass. 853 is NOT here by
	// default anymore (1.3.1: DOT_FILTER gates it, off by default) —
	// the DOT-gated case is covered in TestSNIPortsMatchRules.
	for _, want := range []string{
		"--dport 53 -j NFQUEUE --queue-num 0 --queue-bypass",
		"--dport 443",
		"--dport 8443",
		"--dport 80",
		"--queue-num 1 --queue-bypass",
	} {
		if indexOf(lines, want) < 0 {
			t.Errorf("missing rule fragment %q", want)
		}
	}
	if indexOf(lines, "--dport 853") >= 0 {
		t.Error("853 rule emitted although DOT_FILTER is off")
	}
	// no connbytes cap anymore (§7): every packet on SNI ports is
	// queued until the daemon decides it
	if i := indexOf(lines, "connbytes"); i >= 0 {
		t.Errorf("connbytes rule still emitted: %q", lines[i])
	}
	// chain name is ours only
	if !strings.Contains(lines[0], "-N "+ChainName) {
		t.Errorf("first command should create %s, got %q", ChainName, lines[0])
	}
}

// TestSNIPortsMatchRules is the single-source-of-truth guard for §6:
// the --dport set of the SNI queue rules must equal sniPorts exactly,
// and every sniPorts entry must be recognised by the hook's isSNIPort.
// 1.3.1: 853 (DoT) is NOT in sniPorts anymore — it is queued only when
// DOT_FILTER=1 (fail-closed private DNS must not be queued by default),
// so the default rule set has exactly sniPorts and the DOT-gated set
// has sniPorts + 853.
// 1.3.3: 853 no longer depends on SNI_FILTER either — SNI off + DOT on
// queues 853 alone, and SNI off + DOH on queues 443 alone.
func TestSNIPortsMatchRules(t *testing.T) {
	cfg := DefaultConfig()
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
	if len(got) != len(sniPorts) {
		t.Fatalf("SNI queue rules: dports %v, want sniPorts %v", got, sniPorts)
	}
	for i, p := range sniPorts {
		if got[i] != p {
			t.Fatalf("SNI queue rule %d: dport %d, want %d (sniPorts %v)", i, got[i], p, sniPorts)
		}
		if !isSNIPort(p) {
			t.Fatalf("sniPorts entry %d not recognised by isSNIPort", p)
		}
	}
	// 853 (DoT) is opt-in only: not an SNI port, not queued by default.
	if isSNIPort(853) {
		t.Error("853 (DoT) must NOT be an SNI port anymore (DOT_FILTER gates it)")
	}
	if indexOf(lines, "--dport 853") >= 0 {
		t.Error("853 queued although DOT_FILTER is off")
	}
	if dotPort != 853 {
		t.Errorf("dotPort=%d, want 853", dotPort)
	}
	// every queued SNI port must also be a port the hook inspects
	for _, p := range []uint16{443, 8443, 80, 2053, 2083, 2087, 2096} {
		if !isSNIPort(p) {
			t.Errorf("port %d queued but not recognised by isSNIPort", p)
		}
	}
	// DOT_FILTER on: exactly one extra queue-1 rule, for 853.
	cfg.DOTFilter = true
	lines = joinCmds(setupCommands(cfg, []int{0}, true))
	var gotDot []uint16
	for _, l := range lines {
		if !strings.Contains(l, "--queue-num 1") {
			continue
		}
		fields := strings.Fields(l)
		for i, f := range fields {
			if f == "--dport" && i+1 < len(fields) {
				n, _ := strconv.Atoi(fields[i+1])
				gotDot = append(gotDot, uint16(n))
			}
		}
	}
	if len(gotDot) != len(sniPorts)+1 || gotDot[len(gotDot)-1] != 853 {
		t.Fatalf("DOT_FILTER on: SNI queue dports %v, want sniPorts + 853", gotDot)
	}
	// DOT_FILTER on but SNI off: 853 is still queued (1.3.3: DoT is
	// independent of SNI_FILTER; the handler decides by doh_hosts.txt),
	// and no SNI port is queued.
	cfg.SNIFilter = false
	lines = joinCmds(setupCommands(cfg, []int{0}, true))
	if indexOf(lines, "--dport 853") < 0 {
		t.Error("853 not queued although DOT_FILTER is on (SNI off)")
	}
	for _, p := range sniPorts {
		if indexOf(lines, "--dport "+strconv.Itoa(int(p))) >= 0 {
			t.Errorf("SNI port %d queued although SNI_FILTER is off", p)
		}
	}
}

func TestSetupCommandsFiltersOff(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DNSFilter = false
	cfg.SNIFilter = false
	lines := joinCmds(setupCommands(cfg, []int{0}, true))
	if indexOf(lines, "NFQUEUE") >= 0 {
		t.Error("NFQUEUE rules present although both filters are off")
	}
	if indexOf(lines, "--uid-owner 0 -j RETURN") < 0 {
		t.Error("exemptions should still be generated")
	}
}

func TestSetupCommandsBoxProxyAbsent(t *testing.T) {
	cfg := DefaultConfig()
	// even if a stale app uid is handed in, absent mode must not emit it
	lines := joinCmds(setupCommands(cfg, []int{0, 10234}, false))
	// no BoxProxy-specific exemptions at all (packet-mark matches are the
	// proxy exemptions; "-m connmark --mark" is our own fast path, not one)
	// fix54r45: mark exemptions are unconditional (SelfMark + proxy marks);
	// only the Box app-uid exemption stays gated on presence.
	for _, bad := range []string{"--uid-owner 10234"} {
		if i := indexOf(lines, bad); i >= 0 {
			t.Errorf("BoxProxy exemption %q emitted although BoxProxy is absent: %q", bad, lines[i])
		}
	}
	// generic safety exemptions stay
	if indexOf(lines, "-o lo -j RETURN") < 0 {
		t.Error("loopback exemption must stay in absent mode")
	}
	if indexOf(lines, "--uid-owner 0 -j RETURN") < 0 {
		t.Error("uid 0 exemption must stay in absent mode")
	}
	// filtering itself is unaffected
	if indexOf(lines, "NFQUEUE") < 0 {
		t.Error("NFQUEUE rules missing in absent mode")
	}
}

func TestTeardownCommands(t *testing.T) {
	lines := joinCmds(teardownCommands())
	for _, want := range []string{"-D OUTPUT -j " + ChainName, "-F " + ChainName, "-X " + ChainName} {
		if indexOf(lines, want) < 0 {
			t.Errorf("teardown missing %q", want)
		}
	}
}

func TestDaemonMarkExemption(t *testing.T) {
	d := daemonWithConfig(DefaultConfig()) // fix54r3
	d.exempt = map[int]bool{0: true, 10234: true}
	d.bpPresent.Store(true)
	mark := uint32(16777216)
	if !d.isExempt(nfqueue.Attribute{Mark: &mark}) {
		t.Error("BoxProxy tproxy mark must be exempt")
	}
	other := uint32(12345)
	if d.isExempt(nfqueue.Attribute{Mark: &other}) {
		t.Error("unrelated mark must not be exempt")
	}
	uid := uint32(0)
	if !d.isExempt(nfqueue.Attribute{UID: &uid}) {
		t.Error("root uid (proxy core) must be exempt")
	}
	appUID := uint32(10555)
	if d.isExempt(nfqueue.Attribute{UID: &appUID}) {
		t.Error("random app uid must not be exempt")
	}
	boxUID := uint32(10234)
	if !d.isExempt(nfqueue.Attribute{UID: &boxUID}) {
		t.Error("BoxProxy app uid must be exempt when present")
	}
}

func TestDaemonExemptionBoxProxyAbsent(t *testing.T) {
	// stale exempt set on purpose: absent mode must ignore marks and app uids
	d := daemonWithConfig(DefaultConfig()) // fix54r3
	d.exempt = map[int]bool{0: true, 10234: true}
	d.bpPresent.Store(false)
	// fix54r45: mark exemption unconditional — detection flicker must not
	// reopen the DNS loop.
	mark := uint32(16777216)
	if !d.isExempt(nfqueue.Attribute{Mark: &mark}) {
		t.Error("proxy mark must stay exempt even when BoxProxy detection flickers")
	}
	self := SelfMark
	if !d.isMarkExempt(nfqueue.Attribute{Mark: &self}) {
		t.Error("SelfMark (ipblock builder) must be exempt")
	}
	boxUID := uint32(10234)
	if d.isExempt(nfqueue.Attribute{UID: &boxUID}) {
		t.Error("BoxProxy app uid must NOT be exempt when BoxProxy is absent")
	}
	uid := uint32(0)
	if !d.isExempt(nfqueue.Attribute{UID: &uid}) {
		t.Error("root uid must stay exempt even when BoxProxy is absent")
	}
}

func TestSetupCommandsQUICMode(t *testing.T) {
	// default config: QUIC_MODE=1 — UDP 443 REJECT present, after exemptions.
	// REJECT (not DROP) so the client gets an ICMP port-unreachable and
	// falls back to TCP immediately instead of waiting out its own
	// handshake timeout.
	cfg := DefaultConfig()
	if cfg.QUICMode != 1 {
		t.Fatalf("QUIC_MODE must default to 1, got %d", cfg.QUICMode)
	}
	lines := joinCmds(setupCommands(cfg, []int{0, 10234}, true))
	if indexOf(lines, "REJECT") >= 0 {
		t.Error("mangle chain must not carry REJECT rules")
	}
	rej := joinCmds(rejectCommands(cfg, []int{0, 10234}, true, false))
	i := indexOf(rej, "-p udp --dport 443 -j REJECT")
	if i < 0 {
		t.Fatal("QUIC REJECT rule missing although QUIC_MODE is 1")
	}
	if e := indexOf(rej, "--uid-owner 0 -j RETURN"); e < 0 || e > i {
		t.Error("QUIC REJECT rule must come after the uid exemptions")
	}
	if e := indexOf(rej, "-o lo -j RETURN"); e < 0 || e > i {
		t.Error("QUIC REJECT rule must come after the loopback exemption")
	}
	// no --reject-with: the default is family-correct on both stacks,
	// a literal value would break on the other one.
	for _, l := range rej {
		if strings.Contains(l, "--reject-with") {
			t.Errorf("REJECT must not pin --reject-with: %q", l)
		}
	}
	// QUIC off: no UDP 443 rule at all
	cfg.QUICMode = 0
	lines = joinCmds(setupCommands(cfg, []int{0}, true))
	if i := indexOf(lines, "-p udp --dport 443"); i >= 0 {
		t.Errorf("any UDP 443 rule emitted although QUIC_MODE is 0: %q", lines[i])
	}
	// QUIC_MODE=2 has no rule generator until the 1.4.0 Initial parser
	// lands (loadConfig clamps 2 to 1); a directly built config must
	// not silently emit a queue rule for a handler that does not exist.
	cfg.QUICMode = 2
	lines = joinCmds(setupCommands(cfg, []int{0}, true))
	if i := indexOf(lines, "-p udp --dport 443"); i >= 0 {
		t.Errorf("UDP 443 rule emitted for QUIC_MODE=2 (no handler yet): %q", lines[i])
	}
	// v6 family: the same REJECT, no literal reject-with either.
	cfg.QUICMode = 1
	lines = joinCmds(rejectCommands(cfg, []int{0}, true, true))
	if i := indexOf(lines, "-p udp --dport 443 -j REJECT"); i < 0 {
		t.Error("QUIC REJECT rule missing for the v6 family")
	}
}

// v1.0.9 connmark fast path: decided connections must be resolved in
// the kernel — after every exemption, before QUIC and before the first
// queue rule.
func TestSetupCommandsConnMarkFastPath(t *testing.T) {
	cfg := DefaultConfig()
	lines := joinCmds(setupCommands(cfg, []int{0, 10234}, true))

	allow := "-m connmark --mark " + strconv.FormatUint(uint64(ConnMarkAllow), 10) + "/4294967295 -j RETURN"
	block := "-m connmark --mark " + strconv.FormatUint(uint64(ConnMarkBlock), 10) + "/4294967295 -j DROP"
	ia, ib := indexOf(lines, allow), indexOf(lines, block)
	if ia < 0 || ib < 0 {
		t.Fatalf("connmark rules missing: allow=%d block=%d in %v", ia, ib, lines)
	}
	if ia > ib {
		t.Error("connmark allow rule must precede the block rule")
	}
	// every exemption precedes the connmark rules
	for _, want := range []string{
		"-o lo -j RETURN",
		"--mark 16777216/16777216 -j RETURN",
		"--uid-owner 0 -j RETURN",
		"--uid-owner 10234 -j RETURN",
	} {
		if i := indexOf(lines, want); i < 0 || i > ia {
			t.Errorf("exemption %q must precede connmark rules (at %d, allow at %d)", want, i, ia)
		}
	}
	// connmark rules precede the SNI NFQUEUE rule (DNS capture queue is
	// earlier by design, r27); the QUIC REJECT
	// itself lives in the filter chain now, and the filter chain's own
	// connmark-allow RETURN precedes it (covered in reject_test.go).
	if q := indexOf(joinCmds(rejectCommands(cfg, []int{0, 10234}, true, false)), "-p udp --dport 443 -j REJECT"); q < 0 {
		t.Error("QUIC REJECT rule missing from the filter chain")
	}
	if n := indexOf(lines, "--dport 443 -j NFQUEUE"); n < 0 || ib > n {
		t.Error("connmark rules must precede the SNI NFQUEUE rule")
	}
	// the fast path is independent of the filter switches and of
	// BoxProxy presence: decided flows skip the queues either way
	lines = joinCmds(setupCommands(cfg, []int{0}, false))
	if indexOf(lines, allow) < 0 || indexOf(lines, block) < 0 {
		t.Error("connmark rules must be emitted without BoxProxy too")
	}
}

func TestConnMarkValuesUnique(t *testing.T) {
	if ConnMarkAllow == 0 || ConnMarkBlock == 0 {
		t.Fatal("connmark values must be non-zero (0 means 'no mark')")
	}
	if ConnMarkAllow == ConnMarkBlock {
		t.Fatal("allow and block connmarks must differ")
	}
	for _, m := range DefaultConfig().ProxyMarks {
		if ConnMarkAllow == m || ConnMarkBlock == m {
			t.Fatalf("connmark collides with BoxProxy packet mark %d", m)
		}
	}
}

// applyRules rebuilds the chain from scratch (-N tolerated, then -F),
// so re-applying the same config can never duplicate or strand rules:
// the generated sequence must be deterministic across calls.
func TestSetupCommandsDeterministicRebuild(t *testing.T) {
	cfg := DefaultConfig()
	a := joinCmds(setupCommands(cfg, []int{0, 10234}, true))
	b := joinCmds(setupCommands(cfg, []int{0, 10234}, true))
	if len(a) != len(b) {
		t.Fatalf("rule count differs across rebuilds: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("rule %d differs across rebuilds: %q vs %q", i, a[i], b[i])
		}
	}
	if !strings.Contains(a[1], "-F "+ChainName) {
		t.Errorf("second command must flush the chain, got %q", a[1])
	}
	// exactly one connmark allow and one connmark block rule per rebuild
	n := 0
	for _, l := range a {
		if strings.Contains(l, "-m connmark") {
			n++
		}
	}
	if n != 2 {
		t.Errorf("want exactly 2 connmark rules, got %d", n)
	}
}
