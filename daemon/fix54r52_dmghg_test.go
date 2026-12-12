package main

import (
	"os"
	"path/filepath"
	"testing"
)

// fix54r52: Animation Republic (oneghg/dmghg/omofun) API and video
// CDN host shapes must be safety-exempt even with cloud wildcard/block
// entries present; ads/log subdomains stay blocked, bare domains are
// not whole-allowed.
func TestFix54r52DmghgSafety(t *testing.T) {
	real, err := os.ReadFile(filepath.Join("..", "..", "nora-adblock-fix55", "data", "safety_whitelist.txt"))
	if err != nil {
		t.Skipf("real safety file not available: %v", err)
	}
	dir := t.TempDir()
	writeList(t, dir, "blocklist.txt", "api.dmghg.com\nvideo1.oneghg.com\nads.dmghg.com\nlog.omofun.tv\n")
	writeList(t, dir, "block_wildcard.txt", "*dmghg*\n*oneghg*\n*omofun*\n")
	writeList(t, dir, "whitelist.txt", "")
	writeList(t, dir, "user_blocklist.txt", "")
	writeList(t, dir, "user_whitelist.txt", "")
	writeList(t, dir, "safety_whitelist.txt", string(real))
	writeList(t, dir, "doh_hosts.txt", "")
	lm := NewListManager(dir)
	lm.ReloadIfChanged()
	for _, name := range []string{
		"www.oneghg.com", "api.dmghg.com", "api2.dmghg.net",
		"app.dmghg.cn", "cdn1.dmghg.com", "video1.oneghg.com",
		"vod3.dmghg.com", "img.dmghg.net", "static.omofun.tv",
		"obel9.dmghg.app", "www.omofun.tv",
	} {
		if lm.Blocked(name) {
			t.Errorf("Blocked(%q)=true, want safety exempt", name)
		}
		if lm.BlockedDoH(name) {
			t.Errorf("BlockedDoH(%q)=true, want safety exempt", name)
		}
	}
	for _, name := range []string{"ads.dmghg.com", "log.omofun.tv"} {
		if !lm.Blocked(name) {
			t.Errorf("Blocked(%q)=false, want still blocked", name)
		}
	}
}
