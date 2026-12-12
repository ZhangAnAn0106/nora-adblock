package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func r42Lists(t *testing.T) *ListManager {
	t.Helper()
	real, err := os.ReadFile(filepath.Join("..", "..", "nora-adblock-fix55", "data", "safety_whitelist.txt"))
	if err != nil {
		t.Skipf("real safety file not available: %v", err)
	}
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "connectivitycheck.gstatic.com\ncaptive.apple.com\nwww.msftconnecttest.com\ndetectportal.firefox.com\nplay.googleapis.com\nmtalk.google.com\nads.example.com\n")
	writeList(t, dir, "block_wildcard.txt", "")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt", string(real))
	writeList(t, dir, "doh_hosts.txt", "")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	return lm
}

func TestR42ConnectivitySafety(t *testing.T) {
	lm := r42Lists(t)
	for _, h := range []string{"connectivitycheck.gstatic.com", "captive.apple.com", "www.msftconnecttest.com", "detectportal.firefox.com", "play.googleapis.com", "mtalk.google.com"} {
		if lm.Blocked(h) {
			t.Errorf("%s blocked despite safety", h)
		}
	}
	if !lm.Blocked("ads.example.com") {
		t.Error("ads.example.com should stay blocked")
	}
}

func TestR42RelayExemptScoped(t *testing.T) {
	cmds := setupCommandsFor(DefaultConfig(), []int{0}, false, false)
	found := 0
	for _, c := range cmds {
		j := strings.Join(c, " ")
		if strings.Contains(j, "--sport 1053") {
			found++
			if !strings.Contains(j, "--dport 53") {
				t.Errorf("1053 rule not scoped: %s", j)
			}
		}
	}
	if found != 2 {
		t.Errorf("1053 rules = %d, want 2 (udp+tcp, no Box needed)", found)
	}
}

func TestR42DNSCache(t *testing.T) {
	d := &daemon{lists: r42Lists(t)}
	cfg := DefaultConfig()
	if b, _, _ := d.dnsDecide("ads.example.com", cfg); !b {
		t.Fatal("expected blocked")
	}
	d.lists.block = NewDomainSet()
	if b, _, _ := d.dnsDecide("ads.example.com", cfg); !b {
		t.Fatal("cache should still hit before clear")
	}
	d.dnsCacheMu.Lock()
	d.dnsCache = nil
	d.dnsCacheMu.Unlock()
	if b, _, _ := d.dnsDecide("ads.example.com", cfg); b {
		t.Fatal("after clear should recompute unblocked")
	}
}
