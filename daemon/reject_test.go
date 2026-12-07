package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// xt_REJECT registers with .table = "filter". A REJECT command carrying
// "-t mangle" is refused by the kernel (EINVAL) and the rule silently
// disappears, so the command builders must never emit one.
func TestRejectOnlyInFilterTable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "doh_nets.txt"), []byte("4 1.2.3.4/32\n6 2001:db8::1/128\n"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DOHFilter = true
	cfg.QUICMode = 1
	for _, v6 := range []bool{false, true} {
		mangle := joinCmds(setupCommandsFor(cfg, []int{0}, false, v6))
		if indexOf(mangle, "REJECT") >= 0 {
			t.Fatalf("mangle command list contains REJECT (v6=%v): %s", v6, mangle)
		}
		for _, list := range [][][]string{
			rejectCommands(cfg, []int{0}, false, v6),
			rejectTeardownCommands(),
		} {
			for _, args := range list {
				line := strings.Join(args, " ")
				if strings.Contains(line, "REJECT") && !strings.Contains(line, "-t filter") {
					t.Fatalf("REJECT outside filter: %s", line)
				}
			}
		}
		rej := joinCmds(rejectCommands(cfg, []int{0}, false, v6))
		if indexOf(rej, "-t filter -A "+RejectChainName+" -o lo -j RETURN") < 0 {
			t.Fatalf("loopback exemption missing/out of order: %s", rej)
		}
		qi := indexOf(rej, "-p udp --dport 443 -j REJECT")
		if qi < 0 {
			t.Fatalf("QUIC REJECT missing: %v", rej)
		}
		ci := indexOf(rej, "-m connmark")
		if ci < 0 || ci > qi {
			t.Fatalf("connmark allow must precede the REJECT rules: %v", rej)
		}
	}
}

// verifyRules must fail when the REJECT chain is missing even though the
// mangle chain still carries NFQUEUE, and pass when both are present.
func TestVerifyRulesDetectsMissingReject(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "doh_nets.txt"), []byte("4 1.2.3.4/32\n"), 0644); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(dir, "bin")
	if err := os.MkdirAll(fake, 0755); err != nil {
		t.Fatal(err)
	}
	mangleOnly := "#!/bin/sh\necho '-N NORA_ADBLOCK'\necho '-A NORA_ADBLOCK -p tcp --dport 443 -j NFQUEUE --queue-num 1'\n"
	both := "#!/bin/sh\ncase \"$*\" in\n  *filter*) echo '-N NORA_ADBLOCK_REJ'; echo '-A NORA_ADBLOCK_REJ -p udp --dport 443 -j REJECT'; echo '-A NORA_ADBLOCK_REJ -p tcp --dport 443 -d 1.2.3.4/32 -j REJECT';;\n  *) echo '-N NORA_ADBLOCK'; echo '-A NORA_ADBLOCK -p udp --dport 53 -j NFQUEUE --queue-num 0'; echo '-A NORA_ADBLOCK -p tcp --dport 53 -j NFQUEUE --queue-num 0'; echo '-A NORA_ADBLOCK -p tcp --dport 443 -j NFQUEUE --queue-num 1';;\nesac\n"
	if err := os.WriteFile(filepath.Join(fake, "iptables"), []byte(mangleOnly), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DOHFilter = true
	cfg.QUICMode = 1
	cfg.SNIFilter = false // keep the expected NFQUEUE count at 2 (DNS only)
	if fail := verifyRulesFake(t, fake, cfg); fail == 0 {
		t.Fatal("verifyRules did not notice a missing REJECT chain")
	}
	if err := os.WriteFile(filepath.Join(fake, "iptables"), []byte(both), 0755); err != nil {
		t.Fatal(err)
	}
	if fail := verifyRulesFake(t, fake, cfg); fail != 0 {
		t.Fatalf("verifyRules reported %d failure(s) with a complete rule set", fail)
	}
}

// verifyRules must fail when the OUTPUT jump is missing even though the
// chain itself carries the full rule set: chain present, hook absent.
// The fake answers -S with a complete 2-rule mangle chain (so the NFQUEUE
// count passes) but fails every -C, so only the hook check can fail.
func TestVerifyRulesDetectsMissingHook(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NORA_ADBLOCK_DIR", dir)
	fake := filepath.Join(dir, "bin")
	if err := os.MkdirAll(fake, 0755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncase \"$*\" in\n  *\"-C \"*) exit 1;;\n  *filter*) echo '-N NORA_ADBLOCK_REJ'; echo '-A NORA_ADBLOCK_REJ -p udp --dport 443 -j REJECT';;\n  *) echo '-N NORA_ADBLOCK'; echo '-A NORA_ADBLOCK -p udp --dport 53 -j NFQUEUE --queue-num 0'; echo '-A NORA_ADBLOCK -p tcp --dport 53 -j NFQUEUE --queue-num 0';;\nesac\n"
	if err := os.WriteFile(filepath.Join(fake, "iptables"), []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DNSFilter, cfg.SNIFilter, cfg.DOHFilter, cfg.QUICMode = true, false, false, 0
	if fail := verifyRulesFake(t, fake, cfg); fail == 0 {
		t.Fatal("verifyRules did not notice the missing mangle OUTPUT hook")
	}
}

func verifyRulesFake(t *testing.T, fakeDir string, cfg Config) int {
	t.Helper()
	old := os.Getenv("PATH")
	t.Setenv("PATH", fakeDir+":"+old)
	return verifyRules("iptables", cfg)
}
