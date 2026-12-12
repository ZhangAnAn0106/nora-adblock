package main

import (
	"os"
	"path/filepath"
	"testing"
)

// fix54r13: real safety file from the module tree; p66-plat must be
// exempt on the single Blocked() path DNS/SNI/QUIC all share, and
// SafetyWildCount must report the wildcard lines for startup logs.
func TestFix54r13RealSafetyPlat(t *testing.T) {
	real, err := os.ReadFile(filepath.Join("..", "..", "nora-adblock-fix55", "data", "safety_whitelist.txt"))
	if err != nil {
		t.Skipf("real safety file not available: %v", err)
	}
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "p66-plat.wsukwai.com\np5-plat.wsukwai.com\nv23-3.kwaicdn.com\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt", string(real))
	writeList(t, dir, "doh_hosts.txt", "")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	if lm.SafetyWildCount() == 0 {
		t.Fatal("SafetyWildCount=0, wildcard lines dropped on load")
	}
	for _, name := range []string{"p66-plat.wsukwai.com", "p5-plat.wsukwai.com", "v23-3.kwaicdn.com"} {
		if lm.Blocked(name) {
			t.Errorf("Blocked(%q)=true, want safety exempt", name)
		}
		if lm.BlockedDoH(name) {
			t.Errorf("BlockedDoH(%q)=true, want safety exempt", name)
		}
	}
}
